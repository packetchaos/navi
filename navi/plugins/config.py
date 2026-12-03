import click
import pprint
import getpass
import datetime
import textwrap
from .th_asset_export import asset_export
from .th_vuln_export import vuln_export
from .th_tone_assets import tone_export
from .th_compliance_export import compliance_export
from .fixed_export import fixed_export
from .was_export import grab_scans
from .epss import update_navi_with_epss, zipper_epss_plugin
from .dbconfig import (create_keys_table, create_diff_table, create_assets_table, create_vulns_table,
                       create_compliance_table, create_passwords_table, create_software_table,
                       create_certs_table, create_plugins_table, create_agents_table, create_vuln_route_table,
                       create_vuln_path_table, create_sla_table, create_cpes_table)
from .database import (new_db_connection, create_table, drop_tables, db_query, insert_software, insert_vuln_router,
                       insert_certificates, insert_vuln_paths)
from .fixed_export import calculate_sla, reset_sla, print_sla
from .api_wrapper import request_data, tenb_connection, request_no_response, grab_url
from .agent_to_db import download_agent_data
from restfly import errors as resterrors
from .th_tone_vulns import tone_findings_export
from .plugin_update import plugin_export
from .route_rules import load_route_rules, route_for_plugin
from .recast_rules import download_recast_rules

tio = tenb_connection()


def parse_22869(soft_dict):
    software_data = db_query("select output, asset_uuid from vulns where plugin_id='22869'")
    for data in software_data:
        asset_uuid = data[1]
        for pkg in str(data[0]).splitlines():
            # pkg.split("|")[0] is the package column - read it directly
            if "packages installed" not in pkg:
                string_list = str(pkg.split("|")[0]).split()
                try:
                    if len(string_list[0]) == 2:
                        new_name = "{}-{}".format(string_list[1], string_list[2])
                        if new_name not in soft_dict:
                            soft_dict[new_name] = [asset_uuid]
                        else:
                            soft_dict[new_name].append(asset_uuid)
                    else:
                        new_name = str(string_list[0]).strip()
                        if new_name not in soft_dict:
                            soft_dict[new_name] = [asset_uuid]
                        else:
                            soft_dict[new_name].append(asset_uuid)

                except IndexError:
                    pass


def parse_20811(soft_dict):
    software_data = db_query("select output, asset_uuid from vulns where plugin_id='20811'")
    for data in software_data:
        asset_uuid = data[1]
        # note: this iterates the (output, asset_uuid) row tuple, so the body also runs
        # once on the uuid string. That pass is harmless - a uuid never contains
        # "installed", so nothing is added to soft_dict. Left as-is intentionally; a
        # naive change to str(data[0]).splitlines() would alter the inner parsing.
        for pkg in data:
            my_list = str(pkg).splitlines()
            for item in my_list:
                if "The following software" not in item:
                    if "installed" in item:
                        new_item = item.split(" [installed")
                        try:
                            if new_item[0] not in soft_dict:
                                soft_dict[new_item[0]] = [asset_uuid]
                            else:
                                soft_dict[new_item[0]].append(asset_uuid)
                        except TypeError:
                            pass


def parse_83991(soft_dict):
    software_data = db_query("select output, asset_uuid from vulns where plugin_id='83991'")
    for host in software_data:
        for pkg in host:
            new_list = str(pkg).splitlines()
            for item in new_list[:-1]:
                if "  Location" not in item:
                    if "Error" not in item:
                        if item not in soft_dict:
                            soft_dict[item] = [host[-1]]
                        else:
                            soft_dict[item].append(host[-1])


def threads_check(threads):
    if threads != 20:  # Limit the amount of threads to avoid issues
        click.echo("\nUsing {} thread(s) at your request".format(threads))
        if threads not in range(1, 21):
            click.echo("Enter a value between 1 and 20")
            exit()


def rebuild_tables(tables):
    """
    Support for the '-rebuild' flag on 'navi config update full/assets/vulns'.

    Warns the user that the requested table(s) are about to be wiped, confirms the
    action, then DROPs each table and re-creates it using the matching
    create_table function from dbconfig.  Only the local navi.db is affected;
    nothing in Tenable Vulnerability Management is changed.
    """
    table_map = {"assets": create_assets_table, "vulns": create_vulns_table}

    table_string = " and ".join(tables)

    click.echo("\n" + "*" * 80)
    click.echo("***  -rebuild REQUESTED : THIS IS DESTRUCTIVE  ***")
    click.echo("*" * 80)
    click.echo("\nThe -rebuild flag DROPs the '{}' table(s) in your local navi.db and re-creates "
               "them from scratch.".format(table_string))
    click.echo("Every asset and/or vulnerability record currently in the database will be WIPED so "
               "that this update starts fresh.")
    click.echo("\nThis only affects your local navi.db - no data in Tenable Vulnerability Management "
               "is changed.\n")

    if not click.confirm("Drop the {} table(s) and start fresh?".format(table_string), default=False):
        click.echo("\nRebuild cancelled - your existing data was left alone.\n")
        raise click.Abort()

    database = r"navi.db"
    rebuild_conn = new_db_connection(database)

    for table in tables:
        click.echo("Dropping the {} table...".format(table))
        drop_tables(rebuild_conn, table)

    rebuild_conn.close()

    for table in tables:
        click.echo("Creating a new {} table...".format(table))
        table_map[table]()

    click.echo("\nRebuild complete - downloading into an empty {} table(s).\n".format(table_string))


def rebuild_reminder(tables):
    """
    Displayed after a '-rebuild' update finishes.  The certs, software, vuln_route
    and vuln_paths tables are all derived from asset/vuln data, so they are stale
    once the source tables have been rebuilt.
    """
    click.echo("\n" + "*" * 80)
    click.echo("***  REBUILD COMPLETE  ***")
    click.echo("*" * 80)
    click.echo("\nYour {} table(s) were rebuilt from scratch.  The tables below are derived from your "
               "asset and vulnerability data and are now stale.".format(" and ".join(tables)))
    click.echo("Rebuild them with the following commands:\n")
    click.echo("    navi config certificates      - rebuild the certs table")
    click.echo("    navi config software          - rebuild the software table")
    click.echo("    navi config update route      - rebuild the vuln_route table (routes)")
    click.echo("    navi config update paths      - rebuild the vuln_paths table (paths)\n")


def get_scanner_id(scanner_name):
    try:
        # Receive name, convert to lower-case, then look up the scanner's ID
        for scanner in tio.scanners.list():
            if str(scanner_name).lower() == str(scanner['name']).lower():
                return scanner['uuid']
        return 'NONE'
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


def get_network_id(network_name):
    try:
        # Receive network name, convert to lower-case, then look up the network's uuid
        for net in tio.networks.list():
            if network_name.lower() == str(net['name']).lower():
                return net['uuid']
        return 'None'
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


def create_user(username, password, permission, name, email):
    payload = {"username": "{}".format(str(username)), "password": str(password), "permissions": permission,
               "name": name, "email": "{}".format(str(email))}

    data = request_no_response("POST", "/users", payload=payload)

    return data


def enable_disable_user(user_id, answer):
    if answer == "enable":
        payload = {"enabled": True}
    else:
        payload = {"enabled": False}

    request_no_response("PUT", "/users/" + str(user_id) + "/enabled", payload=payload)


def change_auth_settings(user_id, payload):
    request_no_response("PUT", "/users/{}/authorizations".format(user_id), payload=payload)


def get_user_id(username):
    data = request_data("GET", "/users")
    user_id = 0
    user_uuid = 0
    for u in data["users"]:
        if username.lower() == u["username"]:
            user_id = u["id"]
            user_uuid = u['uuid']
    return user_id, user_uuid


def create_group(group_name):
    payload = {'name': group_name}
    # Using the Delete request because of an API Return issue.
    data = request_no_response("POST", "/groups", payload=payload)

    return data


def add_users(user_id, group_id):
    add_url = "/groups/{}/users/{}".format(group_id, user_id)
    # Using the Delete request because of an API Return issue.
    request_no_response("POST", add_url)


def remove_user(user_id, group_id):
    remove_url = "/groups/{}/users/{}".format(group_id, user_id)
    # Using the Delete request because of an API Return issue.
    request_no_response("DELETE", remove_url)


def get_group_id(group_name):
    data = request_data("GET", "/groups")
    group_id = 0
    group_uuid = 0
    for groups in data["groups"]:

        if group_name == groups["name"]:
            group_id = groups["id"]
            group_uuid = groups["uuid"]
    return group_id, group_uuid


def get_agent_group_id(agent_group_name):
    agent_group_id = None
    agent_group_uuid = None
    for agent_group_instance in tio.agent_groups.list():
        if agent_group_name == str(agent_group_instance["name"]):
            agent_group_id = agent_group_instance["id"]
            agent_group_uuid = agent_group_instance["uuid"]

    return agent_group_id, agent_group_uuid


def create_permission(name, tag_name, uuid, perm_string, perm_type, subject_type):
    payload = {
        "actions": ["{}".format(perm_string)],
        "objects": [
            {
                "name": name,
                "type": perm_type,
                "uuid": str(uuid)
            }
        ],
        "subjects": [{"type": subject_type}],
        "name": "{} : [{}]".format(tag_name, perm_string)
    }
    response = request_data("POST", "/api/v3/access-control/permissions", payload=payload)
    return response


def create_granular_permission(tag_name, uuid, perm_list, perm_type, subject_type, subject_name, subject_uuid):
    payload = {
        "actions": perm_list,
        "objects": [
            {
                "name": tag_name,
                "type": perm_type,
                "uuid": str(uuid)
            }
        ],
        "subjects": [{"name": subject_name, "type": subject_type, "uuid": subject_uuid}],
        "name": "{} : {}".format(tag_name, perm_list)
    }
    response = request_data("POST", "/api/v3/access-control/permissions", payload=payload)
    return response


def grab_can_use_tags():
    # This script supports the Migrate command which adds CanUse to ALLUsers
    data = request_data("GET", "/api/v3/access-control/permissions")

    list_of_tag_uuids = []
    # Filter on just permissions
    for perms in data['permissions']:
        # Need to search for CanUse
        if 'CanUse' in str(perms['actions']):

            # Extract all Tag UUIDs
            for tag in perms['objects']:
                try:
                    if tag['type'] == 'Tag':
                        list_of_tag_uuids.append(tag['uuid'])
                except KeyError:
                    pass
    return list_of_tag_uuids


def update_software():
    database = r'navi.db'
    new_conn = new_db_connection(database)
    drop_tables(new_conn, "software")
    create_software_table()
    soft_dict = {}

    # Grab 22869 Data
    parse_22869(soft_dict)

    # Grab 20811 Data
    parse_20811(soft_dict)

    # grab 83991 Data
    parse_83991(soft_dict)

    with new_conn:
        try:

            for item in soft_dict.items():
                # Save the uuid list as a string
                new_list = [item[0], str(item[1]).strip()]
                insert_software(new_conn, new_list)
            click.echo("\nSoftware imported into a table called 'software'. Use 'navi explore data software'\n\n")
        except IndexError:
            click.echo("\nERROR: You may not have info plugins downloaded or "
                       "you do not have any authenticated assets\n\n")


def update_certificates():
    database = r"navi.db"
    cert_conn = new_db_connection(database)
    cert_conn.execute('pragma journal_mode=wal;')
    cert_conn.execute('pragma cache_size=-10000')
    cert_conn.execute('pragma synchronous=OFF')
    click.echo("\nParsing every output for plugin 10863. This can take some time.\n"
               "\nThe data will be saved in a table named 'certs'\n\n")
    drop_tables(cert_conn, 'certs')
    create_certs_table()
    with cert_conn:
        try:
            cert_data = db_query("select asset_uuid, output from vulns where plugin_id='10863';")
            cert_dict = {}
            
            for certs in cert_data:
                asset_uuid = certs[0]
                first_pass = str(certs[1])
                second_pass = str(first_pass).replace("'", "")
                third_pass = str(second_pass).split("\n")

                for line in third_pass:
                    csv_list = []
                    forth_pass = str(line).split(": ")

                    try:
                        cert_dict[forth_pass[0]] = forth_pass[1]
                    except IndexError:
                        pass

                    csv_list.append(asset_uuid)

                    try:
                        csv_list.append(cert_dict['Subject Name'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Country'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['State/Province'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Locality'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Organization'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Common Name'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Issuer Name'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Organization Unit'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Serial Number'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Version'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Signature Algorithm'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Not Valid Before'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Not Valid After'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Algorithm'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Key Length'])
                    except KeyError:
                        csv_list.append(" ")

                    try:
                        csv_list.append(cert_dict['Signature Length'])
                    except KeyError:
                        csv_list.append(" ")

                insert_certificates(cert_conn, csv_list)
        except IndexError:
            click.echo("\nERROR: You may not have info plugins downloaded or "
                       "you do not have any instances of plugin 10863\n\n")


def grab_epss_today(filename):
    date_info = str(datetime.datetime.now()).split("-")
    year = date_info[0]
    month = date_info[1]
    day = date_info[2][:2]
    update_navi_with_epss(day, month, year, filename)


def grab_data_info():
    click.echo()
    try:
        vuln_count = db_query("select count(*) from vulns;")[0][0]
    except (IndexError, TypeError):
        vuln_count = "Needs updating - run 'navi config update vulns' "
        click.echo("\nNo data in the Vulns table\n")

    try:
        plugin_count = db_query("select count(*) from plugins;")[0][0]
    except (IndexError, TypeError):
        plugin_count = "Needs updating - run 'navi config update vulns' "
        click.echo("\nNo data in the plugins table\n")

    try:
        asset_count = db_query("select count(*) from assets;")[0][0]
    except (IndexError, TypeError):
        asset_count = "Needs updating - run 'navi config update assets' "
        click.echo("\nNo data in the assets table\n")

    try:
        tag_count = db_query("select count(*) from tags;")[0][0]
    except (IndexError, TypeError):
        tag_count = "Needs updating - run 'navi config update assets' "
        click.echo("\nNo data in the tags table\n")

    try:
        compliance_count = db_query("select count(*) from compliance;")[0][0]
    except (IndexError, TypeError):
        compliance_count = "Needs updating - run 'navi config update compliance'"
        click.echo("\nNo data in the compliance table\n")

    try:
        fixed_count = db_query("select count(*) from fixed;")[0][0]
    except (IndexError, TypeError):
        fixed_count = "Needs updating - run 'navi config update fixed' "
        click.echo("\nNo data in the fixed table\n")

    try:
        agent_count = db_query("select count(*) from agents;")[0][0]
    except (IndexError, TypeError):
        agent_count = "Needs updating - run 'navi config update agents'"
        click.echo("\nNo data in the agents table\n")

    try:
        cert_count = db_query("select count(*) from certs;")[0][0]
    except (IndexError, TypeError):
        cert_count = "Needs updating - run 'navi config certificates' "
        click.echo("\nNo data in the certs table\n")

    try:
        software_count = db_query("select count(*) from software;")[0][0]
    except (IndexError, TypeError):
        software_count = "Needs updating - run 'navi config software' "
        click.echo("\nNo data in the software table\n")

    try:
        application_count = db_query("select count(*) from apps;")[0][0]
    except (IndexError, TypeError):
        application_count = "Needs updating"
        click.echo("\nNo data in the apps table\n")

    try:
        epss_count = db_query("select count(*) from epss;")[0][0]
    except (IndexError, TypeError):
        epss_count = "Needs updating - run 'navi config epss'"
        click.echo("\nNo data in the epss table\n")

    try:
        path_count = db_query("select count(distinct path) from vuln_paths;")[0][0]
        total_path = db_query("select count(path) from vuln_paths;")[0][0]
    except (IndexError, TypeError):
        path_count = "Needs updating - run 'navi config update paths' "
        total_path = "Needs updating - run 'navi config update paths' "
        click.echo("\nNo data in the epss table\n")

    try:
        route_count = db_query("select count(*) from vuln_route;")[0][0]
    except (IndexError, TypeError):
        route_count = "Needs updating - run 'navi config update route' "
        click.echo("\nNo data in the epss table\n")

    try:
        recast_count = db_query("select count(*) from recast;")[0][0]
    except (IndexError, TypeError):
        recast_count = "Needs updating - run 'navi config update recast' "
        click.echo("\nNo data in the recast table\n")

    click.echo("-" * 70)
    click.echo("-" * 70)
    click.echo(" " * 25 + "Database Stats")
    click.echo("-" * 70)
    click.echo("-" * 70)
    click.echo()

    click.echo("Vuln Count: {}".format(vuln_count))
    click.echo("Plugin Count: {}".format(plugin_count))
    click.echo("Asset Count: {}".format(asset_count))
    click.echo("Tag Count: {}".format(tag_count))
    click.echo("Compliance Count: {}".format(compliance_count))
    click.echo("Agent Count: {}".format(agent_count))
    click.echo("Fixed Count: {}".format(fixed_count))
    click.echo("Cert Count: {}".format(cert_count))
    click.echo("Software Count: {}".format(software_count))
    click.echo("Application Count: {}".format(application_count))
    click.echo("EPSS CVE Count: {}".format(epss_count))
    click.echo("Unique Path Count: {}".format(path_count))
    click.echo("Total Path Count: {}".format(total_path))
    click.echo("Unique Route Count: {}".format(route_count))
    click.echo("Recast Rule Count: {}".format(recast_count))
    click.echo("-" * 70)
    click.echo()


def display_routes(display_table):
    route_count = 0
    routes = db_query("select * from vuln_route ORDER BY {};".format(display_table))

    click.echo("{:8} {:30} {:20} {:70} {:15}".format("Route ID", "Application Name", "Product Type",
                                                     "Plugin ID Summary", "Total instances"))
    click.echo("-" * 150)
    click.echo()
    for path in routes:
        route_count += 1
        click.echo("{:8} {:30} {:20} {:70} {:15}".format(path[0], textwrap.shorten(path[1], width=30), path[4],
                                                         textwrap.shorten(path[2], width=70), path[3]))

    click.echo("\nTotal: {}\n".format(route_count))


def group_by_plugins():
    # Routes are derived in three layers, first match wins:
    #   1. rules (defaults + the users navi_routes.json / 'navi config routes' imports)
    #   2. the plugins CPE string - 'cpe:/a:apache:tomcat' -> 'Apache Tomcat' + vuln type
    #   3. the plugin name with version junk stripped
    # See route_rules.py for the layers and the navi_routes.json format
    click.echo("\nCreating a Vulnerability Routing Table called vuln-routes\n\n")
    database = r"navi.db"
    route_conn = new_db_connection(database)
    drop_tables(route_conn, 'vuln_route')
    create_vuln_route_table()

    rules, os_routes = load_route_rules()

    plugin_data = db_query("select name, plugin_id, cpe from plugins where severity !='info';")

    # One query for all instance totals instead of one query per plugin
    click.echo("\nCounting vuln instances per plugin\n")
    instance_counts = {}
    for plugin_id, count in db_query("select plugin_id, count(*) from vulns group by plugin_id;"):
        instance_counts[str(plugin_id)] = count

    click.echo("\nOrganizing data\n")
    grouped_plugins = {}
    route_types = {}

    for name, plugin_id, cpe in plugin_data:
        route, vuln_type = route_for_plugin(name, cpe, rules, os_routes)

        route_key = str(route).upper()

        if route_key not in grouped_plugins:
            grouped_plugins[route_key] = []
            # remember the pretty name and type from the first plugin that made the route
            route_types[route_key] = (route, vuln_type)

        grouped_plugins[route_key].append(plugin_id)

    with route_conn:
        route_id = 0
        for route_key, plugin_ids in grouped_plugins.items():
            route_name, vuln_type = route_types[route_key]

            total = 0
            for plugin_inst in plugin_ids:
                total += instance_counts.get(str(plugin_inst), 0)

            route_id += 1
            db_list = [route_id, route_name, str(plugin_ids), total, str(vuln_type)]
            insert_vuln_router(route_conn, db_list)

    click.echo("\nCreated {} routes from {} plugins\n".format(route_id, len(plugin_data)))
    click.echo("\nFinished updating the vuln_route table. Use 'navi explore data route' to view it's context\n")
    click.echo("Customize routes with a navi_routes.json file or 'navi config routes' - "
               "see route_rules.py for the format\n")


def optimize_now():
    click.echo("\nBuilding Indexes for faster querys and tags\n")

    click.echo("\nBuilding Index by plugin_id\n")
    db_query("CREATE INDEX idx_plugin ON vulns (plugin_id);")

    click.echo("\nBuilding Index by plugin_id=19506\n")
    db_query("CREATE INDEX idx_plugin_2 ON vulns (plugin_id) where plugin_id='19506';")

    click.echo("\nBuilding Index by plugin_id=10863\n")
    db_query("CREATE INDEX idx_plugin_3 ON vulns (plugin_id) where plugin_id='10863';")

    click.echo("\nBuilding Index by OSes\n")
    db_query("CREATE INDEX idx_OSes ON vulns (OSes);")

    click.echo("\nBuilding Index by severity\n")
    db_query("CREATE INDEX idx_severity ON vulns (severity);")

    click.echo("\nBuilding Index by cves\n")
    db_query("CREATE INDEX idx_cves ON vulns (cves);")

    click.echo("\nBuilding Index by plugin Name\n")
    db_query("CREATE INDEX idx_name ON vulns (plugin_name);")

    db_query("ANALYZE;")


def display_paths(vuln_paths):
    path_count = 0
    click.echo("{:8} {:8} {:95} {}".format("Path ID", "Plugin ID",
                                           "Path", "Asset UUID"))
    click.echo("-" * 150)
    click.echo()
    for path in vuln_paths:
        path_count += 1
        click.echo("{:8} {:8} {:95} {}".format(path[0], path[1],
                                               textwrap.shorten(path[2], width=95), path[3]))

    click.echo("\nTotal: {}\n".format(path_count))


def search_for_path():
    import re
    click.echo("\nCreating a Vulnerability Path Table called vuln-paths\n\n")
    database = r"navi.db"
    path_conn = new_db_connection(database)
    drop_tables(path_conn, 'vuln_paths')
    create_vuln_path_table()

    pattern = r'''(?ix)
                (?:                                          
                  [a-zA-Z]:\\(?:[\w\s().-]+\\)*[\w\s().-]{3,}     # Windows path with spaces, parentheses
                  |
                  (?:\.{1,2}/|/)(?:[\w.-]+/)*[\w.-]{3,}           # Unix-style paths
                )'''

    search_outputs_for_paths = db_query("select plugin_id, asset_uuid, finding_id, output "
                                        "from vulns where severity !='info' and "
                                        "plugin_name not like '%SSL Certificate%';")
    with path_conn:
        path_id = 0
        for plugin_text in search_outputs_for_paths:
            # plugin_text is the sqlite row tuple - iterate it directly (no need to round-trip it through its repr)
            for plugin_instance in plugin_text:

                # search the plugin text for the path pattern
                matches = re.findall(pattern, plugin_instance)

                def is_valid_path(p):
                    stripped = p.strip()

                    # Remove trailing slash if present
                    if stripped.endswith('/'):
                        stripped = stripped[:-1]

                    # Get the last segment only (filename or last dir)
                    last_segment = stripped.split('/')[-1].split('\\')[-1]

                    # Regex: match version numbers or IPs like 1.2.3 or v1.0.0 or 192.168.0.1
                    version_or_ip_pattern = r'^(v?\d+(\.\d+){1,3}[a-z]?)$'

                    # Exclude if the last segment looks like a version or IP
                    return not re.match(version_or_ip_pattern, last_segment, re.IGNORECASE)

                filtered = [p for p in matches if is_valid_path(p)]

                for m in filtered:
                    path_list = []
                    path_id += 1

                    # Remove meta data
                    scrub_one = str(m).replace("Installed version", " ")
                    scrub_two = str(scrub_one).replace("has not been patched.", " ")
                    scrub_three = str(scrub_two).replace("Remote version", " ")
                    scrub_four = str(scrub_three).replace("Used by services", " ")
                    scrub_five = str(scrub_four).strip()

                    path_list.append(path_id)
                    path_list.append(plugin_text[0])
                    path_list.append(scrub_five)
                    path_list.append(plugin_text[1])
                    path_list.append(plugin_text[2])
                    insert_vuln_paths(path_conn, path_list)

    click.echo("\n Update finished.  Run 'navi explore data paths'\n")


@click.group(help="Configure permissions, scan-groups, users, user-groups, networks, "
                  "sla, smtp, resend, routes, mail, keys and update the navi database")
def config():
    pass


@config.group(help="Change Access Control Permissions")
def permissions():
    pass


@config.group(help="Perform common tasks against Agents and Agent Groups")
def agent():
    pass


@config.group(help="Enable, Disable or add users")
def user():
    pass


@config.group(help="Set, Reset and Calculate SLAs")
def sla():
    pass


@user.group(help="Create a user group or Add/remove a user from a user group")
def group():
    pass


@config.group(help="Create a new network, Change TTL in a network, move assets or scanners")
def network():
    pass


@config.command(help="Enter or Reset your Keys")
@click.option("-clear", is_flag=True, help="Display Keys in Clear Text for confirmation")
@click.option("--access_key", "--a", default="", envvar="NAVI_ACCESS_KEY",
              help="Provide your Access Key (or set NAVI_ACCESS_KEY; prompted for if omitted)")
@click.option("--secret_key", "--s", default="", envvar="NAVI_SECRET_KEY",
              help="Provide your Secret Key (or set NAVI_SECRET_KEY; prompted for if omitted)")
def keys(clear, access_key, secret_key):
    try:
        # create all Tables when keys are added.
        create_keys_table()
        create_diff_table()
        create_vulns_table()
        create_plugins_table()
        create_assets_table()
        create_agents_table()
        create_compliance_table()
        create_sla_table()
        create_cpes_table()

        # Check if the keys are empty
        if access_key == "" or secret_key == "":
            click.echo("\nHey you don't have any Keys!\n")
            if clear:
                access_key = input("Please provide your Access Key : ")
                secret_key = input("Please provide your Secret Key : ")
            else:
                access_key = getpass.getpass("Please provide your Access Key : ")
                secret_key = getpass.getpass("Please provide your Secret Key : ")

        key_dict = (access_key, secret_key)
        database = r"navi.db"
        conn = new_db_connection(database)

        with conn:
            cur = conn.cursor()
            # "Reset" means reset: previous key pairs are removed rather than accumulating
            # on disk (every reader used the last row anyway).
            cur.execute('DELETE from keys')
            sql = '''INSERT or IGNORE into keys(access_key, secret_key) VALUES(?,?)'''
            cur.execute(sql, key_dict)

        click.echo("\nYour keys were entered successfully")
        click.echo("They will be sent to: {}\n".format(grab_url()))
    except Exception as E:
        click.echo("\nThe keys are obtained from TVm and are two strings. "
                   "If you continue to get this error delete the 'navi.db'\n{}\n".format(E))


@config.command(help="Optimize the Database for Large environments")
def optimize():
    optimize_now()


@config.command(help="Enter or Overwrite your SMTP information")
@click.option("--server", default="", help="Provide the Server address ex: smtp.gmail.com")
@click.option("--port", default="", help="Enter the port your Email server uses ex: 587")
@click.option("--email", default="", help="Enter your email address")
@click.option("--password", default="", help="Enter your password")
def smtp(server, port, email, password):

    if server == "":
        server = input("Enter the Email servers address - ex: mail.gmx.com : ")

    if port == "":
        port = input("Enter the port your Email server uses - ex: 587: ")

    if email == "":
        email = input("Enter your Email Address - ex: youremail@gmx.com ")

    if password == "":
        password = getpass.getpass("Enter your email password - : ")
    try:
        database = r"navi.db"
        conn = new_db_connection(database)
        drop_tables(conn, 'smtp')

        create_smtp_table = """CREATE TABLE IF NOT EXISTS smtp (
                                server text,
                                port text,
                                email text, 
                                password text 
                                );"""
        create_table(conn, create_smtp_table)

        info = (server, port, email, password)

        with conn:
            sql = '''INSERT or IGNORE into smtp(server, port, email, password) VALUES(?,?,?,?)'''
            cur = conn.cursor()
            cur.execute(sql, info)
        click.echo("\nYour smtp information was entered successfully\n\n")
    except:
        click.echo("\nThere seems to be a db error. Check your inputs and try again or delete the navi.db\n\n")


@config.command(help="Enter or Overwrite your Resend information - the default email transport. Get a free key at "
                     "https://resend.com; See RESEND_SETUP.md")
@click.option("--from_email", default="", help="Verified sender address ex: hounds@thehounds.ai (default: onboarding@resend.dev)")
def resend(from_email):

    # The key is taken via getpass so it never lands on the command line or in shell history
    api_key = getpass.getpass("Enter your Resend API Key - ex: re_xxxx : ")

    if from_email == "":
        from_email = input("Enter your verified sender address or press Enter "
                           "for onboarding@resend.dev : ")

    if from_email == "":
        from_email = "onboarding@resend.dev"

    try:
        database = r"navi.db"
        conn = new_db_connection(database)
        drop_tables(conn, 'resend')

        create_resend_table = """CREATE TABLE IF NOT EXISTS resend (
                                api_key text,
                                from_email text
                                );"""
        create_table(conn, create_resend_table)

        info = (api_key, from_email)

        with conn:
            sql = '''INSERT or IGNORE into resend(api_key, from_email) VALUES(?,?)'''
            cur = conn.cursor()
            cur.execute(sql, info)
        click.echo("\nYour Resend information was entered successfully - key: ****{} "
                   "sender: {}\n\n".format(str(api_key)[-4:], from_email))
    except:
        click.echo("\nThere seems to be a db error. Check your inputs and try again or delete the navi.db\n\n")


@config.command(help="Import custom route rules from a json file for vuln routing. "
                     "Your rules are checked before the built-in ones when running "
                     "'navi config update route'. See route_rules.py for the json format")
@click.option("--file", required=True, help="Path to your routes json file ex: my_routes.json")
def routes(file):
    import re as regex_check
    import json as json_check

    try:
        with open(file) as fobj:
            rule_data = json_check.load(fobj)
    except Exception as E:
        click.echo("\nCould not read {} - is it valid json?\n".format(file))
        click.echo(E)
        return

    rule_list = rule_data.get("rules", [])

    if not rule_list:
        click.echo("\nNo rules found in {} - expected a 'rules' list. "
                   "See route_rules.py for the format\n".format(file))
        return

    # Validate every regex before we store anything
    for rule in rule_list:
        try:
            regex_check.compile(rule["match"])
            str(rule["route"])
        except Exception as E:
            click.echo("\nBad rule {} - each rule needs a valid 'match' regex "
                       "and a 'route' name\n".format(rule))
            click.echo(E)
            return

    try:
        database = r"navi.db"
        conn = new_db_connection(database)
        drop_tables(conn, 'route_rules')

        create_route_rules_table = """CREATE TABLE IF NOT EXISTS route_rules (
                                rule_order integer,
                                match text,
                                route text,
                                vuln_type text
                                );"""
        create_table(conn, create_route_rules_table)

        with conn:
            cur = conn.cursor()
            rule_order = 0
            for rule in rule_list:
                rule_order += 1
                sql = '''INSERT or IGNORE into route_rules(rule_order, match, route, vuln_type)
                         VALUES(?,?,?,?)'''
                cur.execute(sql, (rule_order, rule["match"], rule["route"], rule.get("type")))

        click.echo("\n{} route rules imported. Run 'navi config update route' to "
                   "rebuild the vuln_route table with them\n\n".format(rule_order))
    except:
        click.echo("\nThere seems to be a db error. Check your inputs and try again or delete the navi.db\n\n")


@config.command(help="Enter a ssh service account User Name, Password and/or private key path")
@click.option("--username", prompt=True, help="SSH service account user name")
@click.option("--password", prompt=True, hide_input=True, default="", show_default=False,
              help="SSH password (press enter to leave blank when using a private key)")
@click.option("--key", "key_file", default="",
              help="Path to a private key file for key-based auth (leave blank to use the password)")
def ssh(username, password, key_file):
    try:
        database = r"navi.db"
        conn = new_db_connection(database)
        drop_tables(conn, 'ssh')

        create_passwords_table()

        # Store an empty key as NULL so push can treat 'no key' uniformly.
        ssh_dict = (username, password, key_file if key_file else None)
        conn = new_db_connection(database)

        with conn:
            sql = '''INSERT or IGNORE into ssh(username, password, key_file) VALUES(?,?,?)'''
            cur = conn.cursor()
            cur.execute(sql, ssh_dict)

        if key_file:
            click.echo("\nYour SSH username, password and key path were entered successfully\n\n")
        else:
            click.echo("\nYour SSH username and password were entered successfully\n\n")
    except:
        click.echo("\nThere seems to be a db error. Check your inputs and try again or delete the navi.db\n\n")


@sla.command(help="Overwrite your SLA information")
@click.option("--critical", default='', help="Set your Critical Vulnerability SLA")
@click.option("--high", default='', help="Set your High Vulnerability SLA")
@click.option("--medium", default='', help="Set your Medium SLA")
@click.option("--low", default='', help="Set your Low SLA")
def reset(critical, high, medium, low):
    if critical == '' and high == '' and medium == '' and low == '':
        click.echo("\nYou Entered Nothing, but chose to reset your SLA.  I'm using the Defaults for you\n")
        # Set Defaults: user could only select one
        reset_sla(7, 14, 30, 180)
        print_sla()
    else:
        if critical == '':
            critical = 7

        if high == '':
            high = 14

        if medium == '':
            medium = 30

        if low == '':
            low = 180

        reset_sla(critical, high, medium, low)
        print_sla()


@sla.command(help="Calculate SLA times")
def calculate():
    try:
        calculate_sla("total")
        calculate_sla("critical")
        calculate_sla("high")
        calculate_sla("medium")
        calculate_sla("low")
        click.echo()
    except:
        click.echo("\n You need to run `navi update fixed` first\n")


@network.command(help="Change the Asset Age Out of a network")
@click.option("--age", default='', required=True, help="Change the Asset Age Out - 90days or more")
@click.option("--net", default='', help="Enter the Network ID")
@click.option("--name", default='', help="Enter the Network name")
def change(age, net, name):
    click.echo("\nChanging the age to {}\n for the network: {}\n".format(age, name))

    if age:
        if 1 <= int(age) <= 365:
            if net:
                if name:
                    click.echo("choose net OR name, not both")
                    exit()

                if len(net) == 36:
                    network_data = request_data('GET', '/networks/' + net)
                    net_name = network_data['name']
                    payload = {"assets_ttl_days": age, "name": net_name, "description": "TTL adjusted by navi"}
                    request_data('PUT', '/networks/' + net, payload=payload)
                else:
                    click.echo("Check the UUID length")
            if name:
                payload = {"assets_ttl_days": age, "name": name, "description": "TTL adjusted by navi"}
                request_data('PUT', '/networks/{}'.format(get_network_id(name)), payload=payload)
        else:
            click.echo("Asset Age Out number must between 1 and 365")
    else:
        click.echo("Please enter a Age value")


@network.command(help="Create a new Network")
@click.option("--name", default='', required=True, help="Create a Network with the Following Name")
@click.option("--description", "--d", default='Navi Created', help="Create a description for your Network")
def new(name, description):
    try:
        click.echo("\nCreating a new network named {}\n".format(name))

        if name:
            tio.networks.create(name, description=description)
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@network.command(help="Move a Scanner or Assets to a Network")
@click.option('--net', default='', required=True, help="Network Name or Network UUID")
@click.option('--scanner', default='', help="Scanner Name or Scanner UUID")
@click.option('--c', default='', help="Move Assets from This Tag Category")
@click.option('--v', default='', help="Move Assets from This Tag Value")
@click.option('--source', required=True, default='00000000-0000-0000-0000-000000000000',
              help="Source Network UUID")
@click.option('--target', default='', help="Move Assets by subnet(s)")
def move(net, scanner, c, v, source, target):
    ip_list = ""
    if scanner != '':
        # Here I just want to check to see if it is an uuid. If it's not 36 chars long, it is not an uuid.
        if len(net) != 36:
            network_id = get_network_id(net)
        else:
            network_id = net

        # Scanner UUIDs have two lengths, both over 35. This isn't bulletproof, but it's good enough for now.
        # I expect a lot from users. :)
        if len(scanner) > 35:
            # This should be an uuid.
            scanner_id = scanner
        else:
            # Let's grab the uuid
            scanner_id = get_scanner_id(scanner)
        try:
            # move the scanner
            tio.networks.assign_scanners(network_id, scanner_id)
        except resterrors.ForbiddenError:
            click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")

    if c != '' and v != '':
        # First grab all the UUIDS in the tag and put them in a list
        click.echo("\nThis feature is limited to 1999 assets; Consider using 'target' option to specify a subnet\n")
        tag_uuid_list = []
        tag_data = db_query("SELECT asset_uuid from tags where tag_key='" + c + "' and tag_value='" + v + "';")
        for uuid in tag_data:
            if uuid not in tag_uuid_list:
                tag_uuid_list.append(uuid[0])

        # then grab the Scanned IP from the vulns table using the UUID as a Key; then put the IPs in a list
        ip_list = ""

        for item in tag_uuid_list:
            ip_address = db_query("select asset_ip from vulns where asset_uuid='{}'".format(item))

            try:
                ip = ip_address[0][0]
                if ip not in ip_list:
                    ip_list = ip_list + "," + ip
            except IndexError:
                pass

    if target:
        ip_list = ip_list + "," + target

    # Current limit is 1999 assets to be moved at once
    payload = {"source": source, "destination": net, "targets": ip_list[1:]}
    request_data("POST", '/api/v2/assets/bulk-jobs/move-to-network', payload=payload)
    click.echo("\nMoving these assets \n {}".format(ip_list[1:]))


@config.command(help="Create a Scanner Group")
@click.option("--name", required=True, help="Name of Scanner Group")
def scan_group(name):
    try:
        tio.scanner_groups.create(name)
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@user.command(help="Add a User to tenable VM - User will be enabled if already exists")
@click.option("--username", "--u", required=True, help="Username")
@click.option("--password", "--p", default=None,
              help="Users password - prompted for (hidden) if omitted, so it stays out of shell history")
@click.option("--permission", "--m", required=True, help="Users Permission: (16,24,32,40,64)")
@click.option("--name", "--n", required=True, help="Users Name")
@click.option("--email", "--e", required=True, help="Users email")
def add(username, password, permission, name, email):
    if password is None:
        password = click.prompt("Password for {}".format(username), hide_input=True,
                                confirmation_prompt=True)
    if len(password) < 11:
        click.echo("Password must be 12 chars, 1 Upper, 1 lower and 1 Special Char")
        exit()

    # Check to see has already been created
    user_id, user_uuid = get_user_id(username)

    if user_id == 0:
        # if the user doesn't exist. Create it.
        create_user(username, password, permission, name, email)
    else:
        # If the user is trying to create the user, and it already exists, Try to enable it instead
        enable_disable_user(user_id, "enable")


@user.command(help="Enable Auth settings or an Account")
@click.argument('uid')
@click.option('-account', is_flag=True, help="Enable User Account")
@click.option('-api', is_flag=True, help="Enable API Access")
@click.option('-pwd', is_flag=True, help="Enable Password Access")
@click.option('-saml', is_flag=True, help="Enable SAML Access")
def enable(uid, api, pwd, saml, account):
    payload = {"api_permitted": False, "password_permitted": False, "saml_permitted": False}
    if api:
        payload["api_permitted"] = True

    if pwd:
        payload["password_permitted"] = True

    if saml:
        payload["saml_permitted"] = True

    if api or pwd or saml:
        change_auth_settings(uid, payload)

    if account:
        enable_disable_user(uid, "enable")

    if not account and not api and not pwd and not saml:
        click.echo("\nYou need to specify an option\n\nIf you want to disable an account use the '-account' option\n")


@user.command(help="Disable a user by ID or auth settings")
@click.argument('uid')
@click.option('-account', is_flag=True, help="Enable User Account")
@click.option('-api', is_flag=True, help="Enable API Access")
@click.option('-pwd', is_flag=True, help="Enable Password Access")
@click.option('-saml', is_flag=True, help="Enable SAML Access")
def disable(uid, account, api, pwd, saml):
    payload = {"api_permitted": True, "password_permitted": True, "saml_permitted": True}

    if api:
        payload["api_permitted"] = False

    if pwd:
        payload["password_permitted"] = False

    if saml:
        payload["saml_permitted"] = False

    if api or pwd or saml:
        change_auth_settings(uid, payload)

    if account:
        enable_disable_user(uid, "disable")

    if not account and not api and not pwd and not saml:
        click.echo("\nYou need to specify an option\n\nIf you want to disable an account use the '-account' option\n")


@group.command(help="Create a new user group")
@click.option("--name", default='', required=True, help="The Name of the user group")
def create(name):
    # Check to see if the group already exists
    group_id, group_uuid = get_group_id(name)
    if group_id == 0:
        create_group(name)
    else:
        print("Your Group already exists. Here is the group id {}".format(group_id))


@group.command(help="Add a User to a user group")
@click.option("--usergroup", default='', required=True, help="The Name of the user group")
@click.option("--name", default='', required=True, help="The User Name to be added")
def add(usergroup, name):
    user_id, user_uuid = get_user_id(name)
    group_id, group_uuid = get_group_id(usergroup)
    add_users(user_id, group_id)


@group.command(help="Remove a User from a user group")
@click.option("--usergroup", default='', required=True, help="The Name of the group")
@click.option("--name", default='', required=True, help="The User Name to be removed")
def remove(usergroup, name):
    user_id, user_uuid = get_user_id(name)
    group_id, group_uuid = get_group_id(usergroup)
    remove_user(user_id, group_id)


@permissions.command(help="Change Access Control Permissions using a Tag")
@click.option('--c', default='', required=True, help="Tag Category name to use")
@click.option('--v', default='', required=True, help="Tag Value to use")
@click.option('--user_name', default='', help="The User you want to assign to the Permission")
@click.option('--user_group', default='', help="The User Group you want to assign to the Permission")
@click.option('--perm', multiple=True,
              type=click.Choice(['CanScan', 'CanView', 'CanEdit', 'CanUse'], case_sensitive=True))
@click.option('--perm_list', default='', help='Added all perms in a comma delimited string to '
                                              'support automation')
def create(c, v, user_name, user_group, perm, perm_list):
    # Create the naming format for the tag permission
    perm_name = "{},{}".format(c, v)
    try:

        tag_uuid = 0
        # Grab the Tag UUID using the value and category given
        for tag in tio.tags.list():

            tag_value = tag['value']
            tag_category = tag['category_name']
            if c == tag_category and v == tag_value:
                tag_uuid = tag['uuid']

        # Add permission by User
        if user_name:
            user_id, uuid = get_user_id(user_name)
            if perm_list:
                resp = create_granular_permission(tag_name=perm_name, uuid=tag_uuid,
                                                  perm_list=list(str(perm_list).split(",")), perm_type="Tag",
                                                  subject_type="User",
                                                  subject_name=user_name, subject_uuid=uuid)
                pprint.pprint(resp)
            else:
                resp = create_granular_permission(tag_name=perm_name, uuid=tag_uuid,
                                                  perm_list=perm, perm_type="Tag", subject_type="User",
                                                  subject_name=user_name, subject_uuid=uuid)
                pprint.pprint(resp)

        # Add permission by User Group
        elif user_group:
            group_id, uuid = get_group_id(user_group)

            if perm_list:
                resp = create_granular_permission(tag_name=perm_name, uuid=tag_uuid,
                                                  perm_list=list(str(perm_list).split(",")), perm_type="Tag",
                                                  subject_type="UserGroup",
                                                  subject_name=user_group, subject_uuid=uuid)
                pprint.pprint(resp)
            else:
                resp = create_granular_permission(tag_name=perm_name, uuid=tag_uuid,
                                                  perm_list=perm, perm_type="Tag", subject_type="UserGroup",
                                                  subject_name=user_group, subject_uuid=uuid)
                pprint.pprint(resp)
        else:
            # If no user or User group Assign it to All Users
            if perm_list:
                permission_response = create_permission(name=perm_name, tag_name=perm_name, uuid=tag_uuid,
                                                        perm_string=list(str(perm_list).split(",")), perm_type="Tag",
                                                        subject_type="AllUsers")
                pprint.pprint(permission_response)
            else:
                permission_response = create_permission(name=perm_name, tag_name=perm_name, uuid=tag_uuid,
                                                        perm_string=perm, perm_type="Tag", subject_type="AllUsers")

                pprint.pprint(permission_response)

    except IndexError:
        click.echo("\nYour Tag might be incorrect. Or you may need to update assets in navi.  "
                   "No tag UUID was returned\n")
        exit()
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@permissions.command(help='Find all Tags without Permissions and apply "CanUse" permissions to AllUsers')
def migrate():
    click.confirm("\n This script finds all tags without any permissions and creates a CANUSE permission. "
                  "Do you want to continue?\n")
    unique_ids = []
    new_list_uuids = []

    # Grab all the Tags with Can Use
    canuse_tags = grab_can_use_tags()

    # Grab all Tags and their names from the navi db
    tag_in_db = db_query("select tag_uuid, tag_key, tag_value from tags;")

    for tag in tag_in_db:
        # reduce the amount of tags uuids, since the navi db has a record for each asset:tag_uuid
        if tag[0] not in unique_ids:
            unique_ids.append(tag[0])
            # create a dict to hold the tag name and the tag uuid
            new_list_uuids.append({"{},{}".format(tag[1], tag[2]): tag[0]})

    # Loop through the list of uuids without permissions
    click.echo("\nCanUse permissions will be created for each of these tags\n")
    for uuid in new_list_uuids:
        for key in uuid:
            if uuid[key] not in canuse_tags:
                # Add permissions for each tag.

                print(str(key), str(uuid[key]))
                create_permission(name=key, tag_name=key, uuid=uuid[key], perm_string="CanUse", perm_type="Tag",
                                  subject_type="AllUsers")

    print()


@config.command(help="Change the Base URL for Navi")
@click.argument('new_url')
@click.option('--allow-non-tenable', 'allow_non_tenable', is_flag=True,
              help="Permit a host outside tenable.com (a proxy you control, for example)")
def url(new_url, allow_non_tenable):
    # Every request carries the API keys in a header, so the base URL decides who receives
    # them. Insist on https and, unless told otherwise, on a Tenable host.
    from urllib.parse import urlsplit
    parts = urlsplit(new_url.strip())
    if parts.scheme != "https" or not parts.netloc:
        click.echo("\nThe URL must start with https:// (your API keys travel in every request). "
                   "Example: https://fedcloud.tenable.com\n")
        return
    host = parts.hostname or ""
    if not (host == "tenable.com" or host.endswith(".tenable.com")) and not allow_non_tenable:
        click.echo("\n{} is not a tenable.com host. If that is really where your API keys should go, "
                   "re-run with --allow-non-tenable.\n".format(host))
        return
    new_url = "https://{}".format(parts.netloc) + (parts.path.rstrip("/") if parts.path else "")

    database = r"navi.db"
    conn = new_db_connection(database)
    drop_tables(conn, 'url')
    create_url_table = """CREATE TABLE IF NOT EXISTS url (name text, url text);"""
    create_table(conn, create_url_table)

    info = ("Custom URL", new_url)
    with conn:
        sql = '''INSERT or IGNORE into url (name, url) VALUES(?,?)'''
        cur = conn.cursor()
        cur.execute(sql, info)


@config.command(help="Populate Navi DB with EPSS data")
@click.option('--day', '--d', default='', help="Day of the Month; EX: 01 NOT 1")
@click.option('--month', '--m', default='', help="Month of the year;EX: 04 NOT 4")
@click.option('--year', '--y', default='', help="Year of your desire;EX: 2023 NOT 23")
@click.option('--filename', default=None, help="Supply the EPSS data manually providing a CSV")
def epss(day, month, year, filename):
    if day and month and year:
        update_navi_with_epss(day, month, year, filename)
    else:
        grab_epss_today(filename)


@config.group(help="Update the local Navi DB, Change Base URL, and update EPSS")
def update():
    pass


@update.command(help="Perform a full update (30d Vulns / 90d Assets)")
@click.option('--threads', default=10,
              help="Control the threads to speed up or slow down downloads - (1-20)")
@click.option('--days', default=None, help="Limit the download to X # of days")
@click.option('--c', default=None, help="Isolate your update to a tag using the provided category")
@click.option('--v', default=None, help="Isolate your update to a tag using the provided value")
@click.option('--state', multiple=True, default=["open", "reopened"],
              type=click.Choice(['open', 'reopened', 'fixed']),
              help='Isolate your update to a particular finding state')
@click.option('--severity', multiple=True, default=["critical", "high", "medium", "low", "info"],
              type=click.Choice(["critical", "high", "medium", "low", "info"]),
              help='Isolate your update to a particular finding severity')
@click.option('--since', default=None, type=click.INT,
              help="Download vulns with state changes after this unix timestamp; overrides --days for the vuln export")
@click.option('--updated_at', default=None, type=click.INT,
              help="Download assets updated after this unix timestamp; overrides --days for the asset export")
@click.option("-rebuild", is_flag=True,
              help="DESTRUCTIVE: Drop the assets and vulns tables, re-create them, then start fresh")
def full(threads, days, c, v, state, severity, since, updated_at, rebuild):
    if threads:
        threads_check(threads)

    exid = '0'

    if rebuild:
        rebuild_tables(["assets", "vulns"])

    if days is None:
        vuln_export(30, exid, threads, c, v, list(state), list(severity),
                    operator="gte", vpr_score=None, plugins=None, since=since)
        asset_export(90, exid, threads, c, v, updated_at=updated_at)
    else:
        vuln_export(days, exid, threads, c, v, list(state), list(severity),
                    operator="gte", vpr_score=None, plugins=None, since=since)
        asset_export(days, exid, threads, c, v, updated_at=updated_at)

    if rebuild:
        rebuild_reminder(["assets", "vulns"])


@update.command(help="Update the Asset Table")
@click.option('--days', default='90', help="Limit the download to X # of days")
@click.option('--exid', default='0', help="Download using a specified Export ID")
@click.option('--threads', default=10,
              help="Control the threads to speed up or slow down downloads - (1-20)")
@click.option('--c', default=None, help="Isolate your update by a tag using the provided category")
@click.option('--v', default=None, help="Isolate your update by a tag using the provided value")
@click.option('--updated_at', default=None, type=click.INT,
              help="Download assets updated after this unix timestamp; overrides --days")
@click.option("-rebuild", is_flag=True,
              help="DESTRUCTIVE: Drop the assets table, re-create it, then start fresh")
def assets(threads, days, exid, c, v, updated_at, rebuild):
    if threads:
        threads_check(threads)

    if exid == ' ':
        exid = '0'

    if rebuild:
        rebuild_tables(["assets"])

    asset_export(days, exid, threads, c, v, updated_at=updated_at)

    if rebuild:
        rebuild_reminder(["assets"])


@update.command(help="Create and Update the Agent table for more advanced Agent use-cases")
def agents():
    click.echo("\n\nGrabbing Agent data and stuffing it into the database in a table called agents. "
               "This can take some time; 5000 agents at a time.\n\n")
    download_agent_data()


@update.command(help="Update the vulns Table")
@click.option('--days', default='30', help="Limit the download to X # of days")
@click.option('--exid', default='0', help="Download using a specified Export ID")
@click.option('--threads', default=10,
              help="Control the threads to speed up or slow down downloads - (1-20)")
@click.option('--c', default=None, help="Isolate your update by a tag using the provided category")
@click.option('--v', default=None, help="Isolate your update by a tag using the provided value")
@click.option('--state', multiple=True, default=["open", "reopened"],
              type=click.Choice(['open', 'reopened', 'fixed']),
              help='Isolate your update to a particular finding state')
@click.option('--severity', multiple=True, default=["critical", "high", "medium", "low", "info"],
              type=click.Choice(["critical", "high", "medium", "low", "info"]),
              help='Isolate your update to a particular finding state')
@click.option('--vpr_score', default=None, help="Isolate your Vuln data to a VPR score")
@click.option('--operator', multiple=False, default="gte", type=click.Choice(["gte", "gt", "lt", "lte"]),
              help="VPR operator")
@click.option("--plugin_id", multiple=True, type=click.INT, default=None,
              help="Plugin ID(s) that you want downloaded. Use multiple values for multiple plugins")
@click.option('--since', default=None, type=click.INT,
              help="Download vulns with state changes after this unix timestamp; overrides --days")
@click.option("-rebuild", is_flag=True,
              help="DESTRUCTIVE: Drop the vulns table, re-create it, then start fresh")
def vulns(threads, days, exid, c, v, state, severity, vpr_score, operator, plugin_id, since, rebuild):
    if threads:
        threads_check(threads)

    if exid == ' ':
        exid = '0'

    if rebuild:
        rebuild_tables(["vulns"])

    vuln_export(days, exid, threads, c, v, list(state), list(severity), vpr_score, operator, list(plugin_id),
                since=since)

    if rebuild:
        rebuild_reminder(["vulns"])


@update.command(help="Update the Compliance data")
@click.option('--days', default='30', help="Limit the download to X # of days")
@click.option('--exid', default='0', help="Download using a specified Export ID")
@click.option('--threads', default=10,
              help="Control the threads to speed up or slow down downloads - (1-20)")
def compliance(threads, days, exid):
    if threads:
        threads_check(threads)

    if exid == ' ':
        exid = '0'

    compliance_export(days, exid, threads)


@update.command(help="Update Navi DB with Fixed data for SLA processing")
@click.option('--c', default='', help="Tag Category name")
@click.option('--v', default='', help="Tag Value")
@click.option('--days', default='30', help="Limit the download to X # of days")
def fixed(c, v, days):
    fixed_export(c, v, days)


@update.command(help="Update the Navi DB with WAS data")
@click.option('--days', default='30', help="Limit the data downloaded a number of days")
def was(days):
    grab_scans(days)


@update.command(help="Populate the Plugin database with All of Tenable's plugins")
@click.option('--size', required=True, default='1000', help="Page size: min 1000, max 10000")
def plugins(size):
    plugin_export(size)


@update.command(help="Download all Recast and Accept rules into the recast table")
def recast():
    download_recast_rules()


@config.command(help="Parse the 3 software plugins and stuff the software into a table called software")
def software():
    update_software()


@config.command(help="Create or delete exclusions")
@click.option('--name', required=True, help="The name of your exclusion")
@click.option('--members', default=None, help="The members of your exclusion, IPs or subnets")
@click.option('--start', required=True,
              help="The start time of the exclusion - YYYY-MM-DD HH:MM")
@click.option('--end', required=True,
              help="The end time of the exclusion - YYYY-MM-DD HH:MM")
@click.option('--freq', multiple=False, required=True, default=["DAILY"],
              type=click.Choice(["ONETIME", "DAILY", "WEEKLY", "MONTHLY", "YEARLY"]),
              help='The frequency of the exclusion')
@click.option('--day')
@click.option('--c', default=None, help='Category of the Tag you want to exclude')
@click.option('--v', default=None, help='Value of the Tag you want to exclude')
def exclude(name, members, start, end, freq, day, c, v):
    try:
        if c:
            if v is None:
                click.echo("You must enter a Value if you are going to Exclude by tag.")
            if v:
                data = db_query("select asset_ip from tags where "
                                "tag_key ='" + str(c) + "' and tag_value = '" + str(v) + "';")
                members_list = []
                for asset in data:
                    members_list.append(asset[0])

                exclude_request = tio.exclusions.create(name=name,
                                                        start_time=datetime.datetime.strptime
                                                        (start, '%Y-%m-%d %H:%M'),
                                                        end_time=datetime.datetime.strptime
                                                        (end, '%Y-%m-%d %H:%M'),
                                                        frequency=freq,
                                                        members=members_list,
                                                        day_of_month=day,
                                                        description="Created using Navi; "
                                                                    "IPs by Tag: {}:{}".format(c, v))

                click.echo(exclude_request)
        else:
            if members is None:
                click.echo("\nYou need to specify a Tag or a IP/subnet to exclude\n")
                exit()
            else:
                exclude_request = tio.exclusions.create(name=name,
                                                        start_time=datetime.datetime.strptime
                                                        (start, '%Y-%m-%d %H:%M'),
                                                        end_time=datetime.datetime.strptime
                                                        (end, '%Y-%m-%d %H:%M'),
                                                        frequency=freq, members=list(members.split(",")),
                                                        day_of_month=day,
                                                        description="Created using Navi: manually entered via the CLI")
                click.echo(exclude_request)
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@agent.command(help="Create a new Agent Group")
@click.option("--name", required=True,
              help="The name of the new Agent Group you want to create")
@click.option("--scanner", default=1, help="Add Agent Group to a specific scanner")
def create(name, scanner):
    try:
        group_creation = tio.agent_groups.create(name=name, scanner_id=scanner)

        click.echo("\nYour agent group: {} has been created.\n\nHere is the ID: {} and UUID : {}"
                   "\n".format(group_creation['name'], str(group_creation['id']), str(group_creation['uuid'])))
    except AttributeError:
        click.echo("Check your API Keys")
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@agent.command(help="Add an agent to a Group")
@click.option("--aid", required=True, help="The agent ID of the agent you want to add ")
@click.option("--gid", required=True, help="The Group ID you want to add the agent(s) to.")
@click.option("--file", default=None, required=False, help="CSV with UUIDs as the first column.")
def add(aid, gid, file):
    try:
        if file:
            # ignore AID and use the file instead
            for agent_info in tio.agents.list():
                print(agent_info['uuid'], agent_info['id'])

            import csv
            with open(file, 'r', newline='') as new_file:
                agent_list = []
                add_agents = csv.reader(new_file)

                for rows in add_agents:
                    # UUID will be in the first column
                    agent_list.append(rows[0])

                for agent_info in tio.agents.list():
                    agent_uuid = agent_info['uuid']
                    agent_id = agent_info['id']
                    if agent_uuid in agent_list:
                        # Add agents to the Group
                        tio.agent_groups.add_agent(gid, agent_id)
        else:
            # Add agent to Group
            tio.agent_groups.add_agent(gid, aid)

            click.echo("\nYour agent has been added to the Group ID: {}\n".format(gid))
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@agent.command(help="Remove an Agent from a Agent Group")
@click.option("--aid", default=None, required=False, help="The agent ID of the agent you want to remove ")
@click.option("--gid", required=True, help="The Group ID you want to add the agent(s) to.")
@click.option("-remove_all", is_flag=True, help="remove all agents from the specific group")
def remove(aid, gid, remove_all):
    try:
        if remove_all:
            for agent_id_for_removal in tio.agent_groups.details(gid)['agents']:
                tio.agent_groups.delete_agent(gid, agent_id_for_removal['id'])
        else:
            # Remove an agent from a Group
            tio.agent_groups.delete_agent(gid, aid)

            click.echo("\nYour agent has been removed from the Group ID: {}\n".format(gid))
    except AttributeError:
        click.echo("Check your API Keys")
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@agent.command(help="Unlink an by Agent ID")
@click.option("--aid", required=True, help="The Agent ID of the agent you want to unlink")
def unlink(aid):
    try:
        tio.agents.unlink(aid)
        click.echo("\nYour Agent: {} has been unlinked".format(aid))
    except AttributeError:
        click.echo("Check your API Keys")
    except resterrors.ForbiddenError:
        click.echo("\nYou do not have access to this endpoint. Check with your Tenable VM Admin.\n")


@agent.command(help="Create a Agent group based on a Tag")
@click.option('--c', default=None, help="Tag Category")
@click.option('--v', default=None, help="Tag Value")
@click.option('--agent_group', default=None, help="New Agent group name")
@click.option("--scanner", default=1, help="Add Agent Group to a specific scanner")
def bytag(c, v, agent_group, scanner):
    # Check to see if the Agent Group exists
    agent_group_id, agent_group_uuid = get_agent_group_id(agent_group)

    if not agent_group_id:
        # If the Agent group returns a None value, create a new Agent Group
        click.echo("\nGroup wasn't found, creating new group\n")
        group_creation = tio.agent_groups.create(name=agent_group, scanner_id=scanner)
        a_group_id = group_creation['id']
    else:
        a_group_id = agent_group_id

    # grab all of the agent IDs in the tag group.
    agent_data_from_db = db_query("select agents.agent_uuid from agents "
                                  "LEFT JOIN tags ON agents.asset_uuid = tags.asset_uuid "
                                  "where tags.tag_value='{}' AND tags.tag_key='{}';".format(v, c))

    for agent_ids in agent_data_from_db:
        tio.agent_groups.add_agent(a_group_id, agent_ids[0])


@config.command(help="Parse plugin 10863(certificate information) into it's own table in the database")
def certificates():
    update_certificates()


@update.command(help="Update Everything:Assets, Vulns, Audits, Agents, Fixed, EPSS, WAS, Software, Certs "
                     "and Recast rules")
@click.option('--threads', default=10,
              help="Control the threads to speed up or slow down downloads - (1-20)")
@click.option('--days', default=30, help="Limit the download to X # of days")
@click.option('--c', default=None, help="Isolate your update to a tag using the provided category")
@click.option('--v', default=None, help="Isolate your update to a tag using the provided value")
@click.option('--state', multiple=True, default=["open", "reopened"],
              type=click.Choice(['open', 'reopened', 'fixed']),
              help='Isolate your update to a particular finding state')
@click.option('--severity', multiple=True, default=["critical", "high", "medium", "low", "info"],
              type=click.Choice(["critical", "high", "medium", "low", "info"]),
              help='Isolate your update to a particular finding severity')
@click.option("-apps", is_flag=True, help="Avoid updating the WAS tables")
@click.option("-audits", is_flag=True, help="Avoid updating the compliance table")
@click.option("-fixes", is_flag=True, help="Avoid updating the fixed table")
@click.option("-recast", is_flag=True, help="Avoid updating the recast table")
def everything(threads, days, c, v, state, severity, apps, audits, fixes, recast):
    import time
    start = time.time()
    click.echo("*" * 70)
    click.echo("    Updating the Vulns and Plugins Tables from the vulns export API")
    click.echo("-" * 70)
    vuln_export(30, "0", threads, c, v, list(state), list(severity),
                operator="gte", vpr_score=None, plugins=None)

    click.echo("*" * 70)
    click.echo("    Updating the Assets and Tags Tables from the asset export API")
    click.echo("-" * 70)
    asset_export(90, "0", threads, c, v)

    if not audits:
        click.echo("*" * 70)
        click.echo("    Updating the Compliance Table from the Compliance export API")
        click.echo("-" * 70)
        compliance_export(days, "0", threads)

    if not apps:
        click.echo("*" * 70)
        click.echo("Updating the Was data from the WAS SCAN endpoints(soon to be exports)")
        click.echo("-" * 70)
        grab_scans(days)

    if not fixes:
        click.echo("*" * 70)
        click.echo("Updating the Fixed Table with Fixed vulns from the vulns export API")
        click.echo("-" * 70)
        fixed_export(c, v, days)

    click.echo("*" * 70)
    click.echo("Updating the Cert Table with Certificate Information parsed from plugin 10863")
    click.echo("-" * 70)
    update_certificates()

    click.echo("*" * 70)
    click.echo("Updating the Software table by parsing plugins - 22869(linux),20811(Windows),83991(Mac)")
    click.echo("-" * 70)
    update_software()

    click.echo("*" * 70)
    click.echo("   Updating the Agent table with agent data from the Agent API endpoint")
    click.echo("-" * 70)
    download_agent_data()

    if not recast:
        click.echo("*" * 70)
        click.echo("   Updating the Recast table with Recast and Accept rules from the Recast API")
        click.echo("-" * 70)
        download_recast_rules()

    click.echo("*" * 70)
    click.echo("Updating the EPSS table with EPSS data from EPSS downloadble CSV")
    click.echo("-" * 70)
    grab_epss_today(None)

    click.echo("*" * 70)
    click.echo("Parsing Paths out of each Plugin and creating a Table called vuln_paths")
    click.echo("-" * 70)
    search_for_path()

    click.echo("*" * 70)
    click.echo("Grouping vulnerabilities together by Application Name in a table called Vuln_routes")
    click.echo("-" * 70)
    group_by_plugins()

    click.echo("*" * 70)
    click.echo("Optimizing Data. This will take a long time.")
    click.echo("-" * 70)
    optimize_now()

    end = time.time()
    click.echo("\nNow that we are done, let's check all of the tables.")
    click.echo("-" * 52)
    click.echo("-" * 52)
    grab_data_info()

    click.echo("*" * 60)
    click.echo("This is how long it took: {} Seconds".format(str(end - start)))
    click.echo("-" * 60)
    click.echo("\n\n")


@update.command(help="Create a zipper table for merging EPSS data with Plugins")
def zipper():
    zipper_epss_plugin()


@update.command(help="Group Plugins by Application/Operating system for routing vulns")
def route():
    group_by_plugins()


@update.command(help="Divide routes by Paths found in the plugin output")
def paths():
    search_for_path()


@update.command(help="TONE")
@click.option('--exid', default='0', help="Enter your own Export ID for downloading data")
@click.option("-a", "-assets", is_flag=True, help="Download Tenable One Asset Data")
@click.option("-f", "-findings", is_flag=True, help="Download Tenable One Finding Date")
@click.option("--threads", default=1, help="The amount of threads to be used for downloads; default is 1.")
def tone(exid, a, f, threads):
    if a:
        tone_export(exid, threads=threads)
    if f:
        tone_findings_export(ex_uuid=exid, threads=threads)