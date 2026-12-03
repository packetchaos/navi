"""
Recast and Accept rules for Tenable Vulnerability Management.

A recast rule changes the severity of the findings it matches (RECAST) or accepts their
risk (ACCEPT).  Host audit (compliance) findings use CHANGE_RESULT and ACCEPT_RESULT
instead.  Every rule carries a filter that decides which findings the rule touches:

    {"and": [{"property": "definition.id", "operator": "eq", "value": ["19506"]},
             {"property": "asset.name", "operator": "eq", "value": ["web01"]}]}

Tenable API endpoints used:

    POST   /v1/recast/rules/search      - list rules a page at a time (max 500 per page)
    GET    /v1/recast/rules/{rule_id}   - rule details
    POST   /v1/recast/rules             - create a rule
    PUT    /v1/recast/rules/{rule_id}   - update a rule (the full rule is sent every time)
    DELETE /v1/recast/rules/{rule_id}   - delete a rule

navi commands built on this module:

    navi config update recast            - download every rule into the recast table
    navi explore info recast             - display rules live from Tenable VM
    navi action recast create            - create a rule
    navi action recast update <rule_id>  - change a rule
    navi action delete recast <rule_id>  - delete a rule
"""
import os
import json
import uuid
import click
import textwrap
from datetime import datetime, timezone
from sqlite3 import Error
import requests
from .api_wrapper import request_data, grab_url, grab_headers, REQUEST_TIMEOUT
from .database import new_db_connection, drop_tables, insert_recast, db_query
from .dbconfig import create_recast_table

RESOURCE_TYPES = ["HOST", "HOST_AUDIT", "WEBAPP"]

# RECAST and ACCEPT are for vulnerabilities (HOST) and web apps (WEBAPP).
# CHANGE_RESULT and ACCEPT_RESULT are for host audits (HOST_AUDIT).
VULN_ACTIONS = ["RECAST", "ACCEPT"]
AUDIT_ACTIONS = ["CHANGE_RESULT", "ACCEPT_RESULT"]
RECAST_ACTIONS = VULN_ACTIONS + AUDIT_ACTIONS

SEVERITIES = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
ORIGINAL_SEVERITIES = SEVERITIES + ["MIXED"]
COMPLIANCE_RESULTS = ["PASSED", "FAILED", "WARNING"]

# The search endpoint returns at most 500 rules per page
SEARCH_PAGE_LIMIT = 500

# Filter properties that only make sense for one kind of rule, mapped to the navi option
# that creates them, so error messages can point at the option the user typed.
VULN_ONLY_PROPERTIES = {"definition.id": "--plugin", "definition.cve": "--cve", "port": "--port"}
AUDIT_ONLY_PROPERTIES = {"compliance.audit_file": "--audit_file", "compliance.audit_name": "--audit_name"}


def valid_rule_id(rule_id):
    # Rule IDs are UUIDs.  Checking that keeps anything else from being placed in the API path.
    try:
        uuid.UUID(str(rule_id))
        return True
    except ValueError:
        click.echo("\n'{}' is not a valid Recast rule ID.  Rule IDs look like this: "
                   "810207f8-a9de-4bc8-8b7c-3f149b12ec94\n".format(rule_id))
        click.echo("Use 'navi explore info recast' to find your rule IDs\n")
        return False


def grab_recast_rule(rule_id):
    rule_details = request_data('GET', '/v1/recast/rules/{}'.format(rule_id))

    # A 404 comes back as an error message instead of a rule
    if rule_details and 'rule_id' in rule_details:
        return rule_details
    return None


def search_recast_rules(limit, next_token=None):
    payload = {"limit": limit}

    # 'next' is a cursor from the previous page; leave it off for the first page
    if next_token:
        payload["next"] = next_token

    return request_data('POST', '/v1/recast/rules/search', payload=payload)


def grab_all_recast_rules():
    # Returns every rule, or None if any page fails, so a partial download never replaces good data
    rule_list = []
    next_token = None
    seen_tokens = []

    while True:
        page_of_rules = search_recast_rules(SEARCH_PAGE_LIMIT, next_token)

        if not page_of_rules or 'rules' not in page_of_rules:
            return None

        rule_list.extend(page_of_rules['rules'])

        try:
            next_token = page_of_rules['pagination']['next']
        except KeyError:
            next_token = None

        # Stop on the last page, or if the API hands back a cursor we have already used
        if not next_token or next_token in seen_tokens or not page_of_rules['rules']:
            break

        seen_tokens.append(next_token)

    return rule_list


def normalize_expires_at(expires_at):
    """
    Accepts a date (2026-12-31) or an ISO 8601 date-time (2026-12-31T17:00:00Z) and returns
    the UTC format the API expects.  A date by itself expires at the end of that day (UTC).
    Times without a timezone are treated as UTC.  Returns None if the value can't be read.
    """
    expiration_text = str(expires_at).strip()

    try:
        if len(expiration_text) == 10:
            expiration_date = datetime.strptime(expiration_text, "%Y-%m-%d")
            return expiration_date.strftime("%Y-%m-%dT23:59:59Z")

        expiration_date = datetime.fromisoformat(expiration_text.replace("Z", "+00:00"))
    except ValueError:
        return None

    if expiration_date.tzinfo:
        expiration_date = expiration_date.astimezone(timezone.utc)

    return expiration_date.strftime("%Y-%m-%dT%H:%M:%SZ")


def expiration_in_the_past(expires_at):
    expiration_date = datetime.strptime(expires_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    return expiration_date <= datetime.now(timezone.utc)


def load_filter_json(filter_json):
    """
    Reads a raw recast filter from a json string or a path to a json file.
    The filter must have exactly one 'and' or 'or' list of conditions.
    Returns the filter, or None after explaining what is wrong.
    """
    try:
        if os.path.isfile(filter_json):
            with open(filter_json, 'r') as filter_file:
                custom_filter = json.load(filter_file)
        else:
            custom_filter = json.loads(filter_json)
    except (ValueError, OSError) as json_error:
        click.echo("\nI couldn't read your --filter_json.  It must be valid json or a path to a json file.")
        click.echo("{}\n".format(json_error))
        return None

    filter_example = '{"and": [{"property": "definition.id", "operator": "eq", "value": ["19506"]}]}'

    if not isinstance(custom_filter, dict) or len(custom_filter) != 1 or \
            list(custom_filter)[0] not in ("and", "or") or not isinstance(list(custom_filter.values())[0], list):
        click.echo("\nYour --filter_json needs exactly one 'and' or 'or' list of conditions.  Example:")
        click.echo("{}\n".format(filter_example))
        return None

    return custom_filter


def build_named_conditions(plugin_ids, cves, asset_names, ip_addresses, port, audit_file, audit_name):
    # Turn navi's named filter options into recast filter conditions
    named_conditions = []

    if plugin_ids:
        named_conditions.append({"property": "definition.id", "operator": "eq",
                                 "value": [str(plugin_id) for plugin_id in plugin_ids]})
    if cves:
        named_conditions.append({"property": "definition.cve", "operator": "eq",
                                 "value": [str(cve).strip().upper() for cve in cves]})
    if asset_names:
        named_conditions.append({"property": "asset.name", "operator": "eq",
                                 "value": [str(asset_name) for asset_name in asset_names]})
    if ip_addresses:
        named_conditions.append({"property": "asset.ipv4_addresses", "operator": "eq",
                                 "value": [str(ip_address) for ip_address in ip_addresses]})
    if port is not None:
        named_conditions.append({"property": "port", "operator": "eq", "value": int(port)})
    if audit_file:
        named_conditions.append({"property": "compliance.audit_file", "operator": "eq", "value": [str(audit_file)]})
    if audit_name:
        named_conditions.append({"property": "compliance.audit_name", "operator": "eq", "value": [str(audit_name)]})

    return named_conditions


def build_recast_filter(named_conditions, custom_filter):
    """
    Named options are always AND'ed together.  When --filter_json is also used, its 'and'
    list is extended with the named conditions.  An 'or' filter can't be mixed with named
    options because the result would be ambiguous.  Returns None after explaining a conflict.
    """
    if custom_filter is None:
        return {"and": named_conditions}

    if not named_conditions:
        return custom_filter

    if "and" in custom_filter:
        return {"and": custom_filter["and"] + named_conditions}

    click.echo("\nAn 'or' filter in --filter_json can't be combined with the named filter options "
               "(--plugin, --cve, --asset, --ip, --port, --audit_file, --audit_name).")
    click.echo("Put every condition in your --filter_json instead.\n")
    return None


def filter_values_for_property(recast_filter, property_name):
    # Walk the filter, including nested and/or blocks, and collect the values for one property
    found_values = []

    for filter_key in ("and", "or"):
        for condition in recast_filter.get(filter_key, []) if isinstance(recast_filter, dict) else []:
            if not isinstance(condition, dict):
                continue
            if "and" in condition or "or" in condition:
                found_values.extend(filter_values_for_property(condition, property_name))
            elif condition.get("property") == property_name:
                condition_value = condition.get("value")
                if isinstance(condition_value, list):
                    found_values.extend(str(each_value) for each_value in condition_value)
                elif condition_value is not None:
                    found_values.append(str(condition_value))

    return found_values


def filter_properties(recast_filter):
    # Every property used anywhere in the filter
    property_names = []

    for filter_key in ("and", "or"):
        for condition in recast_filter.get(filter_key, []) if isinstance(recast_filter, dict) else []:
            if not isinstance(condition, dict):
                continue
            if "and" in condition or "or" in condition:
                property_names.extend(filter_properties(condition))
            elif "property" in condition:
                property_names.append(condition["property"])

    return property_names


def validate_recast_rule(resource_type, action, severity, original_severity, compliance_result, recast_filter):
    """
    Catch the mistakes the API would reject before we send anything, so the user gets a
    clear message instead of a generic 400.  Returns a list of problems; empty means valid.
    """
    rule_problems = []

    if resource_type == "HOST_AUDIT" and action in VULN_ACTIONS:
        rule_problems.append("HOST_AUDIT rules use the CHANGE_RESULT or ACCEPT_RESULT action, not {}".format(action))

    if resource_type != "HOST_AUDIT" and action in AUDIT_ACTIONS:
        rule_problems.append("{} only works on HOST_AUDIT rules.  {} rules use RECAST or "
                             "ACCEPT".format(action, resource_type))

    if action == "RECAST" and not severity:
        rule_problems.append("RECAST rules need a new severity: --severity NONE, LOW, MEDIUM, HIGH or CRITICAL")

    # NONE is accepted for actions without a severity so '--severity NONE' can mean "not applicable"
    if action != "RECAST" and severity and severity != "NONE":
        rule_problems.append("--severity only applies to RECAST rules")

    if original_severity and action not in VULN_ACTIONS:
        rule_problems.append("--original_severity only applies to RECAST and ACCEPT rules")

    if action == "CHANGE_RESULT" and not compliance_result:
        rule_problems.append("CHANGE_RESULT rules need a new result: --compliance_result PASSED, FAILED or WARNING")

    if action != "CHANGE_RESULT" and compliance_result:
        rule_problems.append("--compliance_result only applies to CHANGE_RESULT rules")

    property_names = filter_properties(recast_filter) if recast_filter else []

    if not property_names:
        rule_problems.append("Your rule needs a filter.  Use --plugin, --cve, --asset, --ip, --port, "
                             "--audit_file, --audit_name or --filter_json")

    for property_name in property_names:
        if resource_type == "HOST_AUDIT" and property_name in VULN_ONLY_PROPERTIES:
            rule_problems.append("{} ({}) can't be used on HOST_AUDIT rules".format(
                VULN_ONLY_PROPERTIES[property_name], property_name))

        if resource_type != "HOST_AUDIT" and property_name in AUDIT_ONLY_PROPERTIES:
            rule_problems.append("{} ({}) only works on HOST_AUDIT rules".format(
                AUDIT_ONLY_PROPERTIES[property_name], property_name))

    # Tenable marks both audit properties as required for host audit rules
    if resource_type == "HOST_AUDIT" and property_names:
        for property_name, option_name in AUDIT_ONLY_PROPERTIES.items():
            if property_name not in property_names:
                rule_problems.append("HOST_AUDIT rules need {} ({})".format(option_name, property_name))

    return rule_problems


def report_problems(rule_problems):
    click.echo("\nI can't send this rule to Tenable VM yet:\n")
    for problem in rule_problems:
        click.echo("    - {}".format(problem))
    click.echo()


def build_rule_value(action, severity, original_severity, compliance_result, comment, false_positive):
    rule_value = {"action": action}

    if action == "RECAST":
        rule_value["severity"] = severity

    if original_severity and action in VULN_ACTIONS:
        rule_value["original_severity"] = original_severity

    if action == "CHANGE_RESULT":
        rule_value["compliance_result"] = compliance_result

    if comment:
        rule_value["comment"] = comment

    if false_positive is not None:
        rule_value["false_positive"] = bool(false_positive)

    return rule_value


def build_recast_payload(rule_name, description, resource_type, rule_value, recast_filter, expires_at,
                         disabled=None, disabled_reason=None):
    recast_payload = {"resource_type": resource_type, "rule_value": rule_value, "filter": recast_filter}

    # Tenable generates a rule name when one isn't supplied
    if rule_name:
        recast_payload["rule_name"] = rule_name

    if description:
        recast_payload["description"] = description

    # Leaving expires_at off means the rule never expires
    if expires_at:
        recast_payload["expires_at"] = expires_at

    if disabled is not None:
        recast_payload["disabled_details"] = {"disabled": bool(disabled)}
        if disabled and disabled_reason:
            recast_payload["disabled_details"]["disabled_reason"] = disabled_reason

    return recast_payload


def parse_recast_rule(rule):
    # Flatten a rule from the API into a row for the recast table (same order as insert_recast)
    rule_value = rule.get('rule_value', {})
    disabled_details = rule.get('disabled_details', {})
    recast_filter = rule.get('filter', {})

    recast_list = [rule.get('rule_id', " "),
                   rule.get('rule_name', " "),
                   rule.get('description', " "),
                   rule.get('resource_type', " "),
                   rule_value.get('action', " "),
                   rule_value.get('severity', " "),
                   rule_value.get('original_severity', " "),
                   rule_value.get('compliance_result', " "),
                   rule_value.get('comment', " "),
                   str(rule_value.get('false_positive', " ")),
                   json.dumps(recast_filter),
                   ",".join(filter_values_for_property(recast_filter, "definition.id")) or " ",
                   ",".join(filter_values_for_property(recast_filter, "definition.cve")) or " ",
                   rule.get('expires_at', " "),
                   str(disabled_details.get('disabled', False)),
                   disabled_details.get('disabled_reason', " "),
                   disabled_details.get('disabled_at', " "),
                   disabled_details.get('disabled_by', " "),
                   rule.get('created_by', " "),
                   rule.get('created_at', " "),
                   rule.get('updated_by', " "),
                   rule.get('updated_at', " "),
                   rule.get('last_processed_at', " "),
                   rule.get('container_id', " ")]

    return recast_list


def download_recast_rules():
    click.echo("\nDownloading your Recast and Accept rules from Tenable VM...\n")

    rule_list = grab_all_recast_rules()

    if rule_list is None:
        click.echo("\nI couldn't download your Recast rules, so I left your recast table alone.")
        click.echo("You need the Administrator role or the VM_RECAST READ privilege.\n")
        return

    database = r"navi.db"
    recast_conn = new_db_connection(database)
    recast_conn.execute('pragma journal_mode=wal;')

    # Start fresh every time: this removes deleted rules and any recast table left by older navi versions
    drop_tables(recast_conn, 'recast')
    create_recast_table()

    with recast_conn:
        for rule in rule_list:
            insert_recast(recast_conn, parse_recast_rule(rule))

    recast_conn.close()

    click.echo("{} Recast rule(s) were saved to the recast table.".format(len(rule_list)))
    click.echo("Use 'navi explore query \"select * from recast;\"' to explore them.\n")


def save_recast_rule_to_db(rule):
    # Keep navi.db in step after a create or update, without a full download
    create_recast_table()
    database = r"navi.db"
    recast_conn = new_db_connection(database)
    try:
        with recast_conn:
            insert_recast(recast_conn, parse_recast_rule(rule))
    except Error:
        click.echo("Your rule was saved in Tenable VM, but your navi.db recast table is from an older "
                   "version of navi.\nRun 'navi config update recast' to rebuild it.\n")
    recast_conn.close()


def remove_recast_rule_from_db(rule_id):
    recast_table_exists = db_query("select name from sqlite_master where type='table' and name='recast';")

    if recast_table_exists:
        db_query("DELETE from recast where rule_id=?;", (rule_id,))


def display_recast_rules(limit):
    rule_page = search_recast_rules(limit)

    if not rule_page or 'rules' not in rule_page:
        click.echo("\nI couldn't get your Recast rules.  You need the Administrator role or the "
                   "VM_RECAST READ privilege.\n")
        return

    click.echo("\n{:36s} {:40s} {:10s} {:14s} {:10s} {:12s} {}".format("Rule ID", "Rule Name", "Type", "Action",
                                                                     "New Value", "Expires", "Disabled"))
    click.echo("-" * 150)

    for rule in rule_page['rules']:
        rule_value = rule.get('rule_value', {})

        # Show the new severity for RECAST rules and the new result for CHANGE_RESULT rules
        new_value = rule_value.get('severity') or rule_value.get('compliance_result') or "-"
        expires = str(rule.get('expires_at', "Never"))[:10]
        disabled = "Yes" if rule.get('disabled_details', {}).get('disabled') else "No"

        click.echo("{:36s} {:40s} {:10s} {:14s} {:10s} {:12s} {}".format(
            str(rule.get('rule_id')), textwrap.shorten(str(rule.get('rule_name', " ")), width=40),
            str(rule.get('resource_type')), str(rule_value.get('action')), str(new_value), expires, disabled))

    try:
        total_rules = rule_page['pagination']['total']
    except KeyError:
        total_rules = len(rule_page['rules'])

    click.echo("\nDisplaying {} of {} rule(s).".format(len(rule_page['rules']), total_rules))
    click.echo("Use 'navi explore info recast --rule_id <rule id>' for details, or "
               "'navi config update recast' to save every rule to navi.db\n")


def filter_lines(recast_filter, indent="    "):
    # Readable lines for a filter, indenting nested and/or blocks
    lines = []

    for filter_key in ("and", "or"):
        if filter_key not in recast_filter:
            continue

        lines.append("{}{}:".format(indent, filter_key.upper()))

        for condition in recast_filter[filter_key]:
            if isinstance(condition, dict) and ("and" in condition or "or" in condition):
                lines.extend(filter_lines(condition, indent + "    "))
            elif isinstance(condition, dict):
                condition_value = condition.get('value')
                if isinstance(condition_value, list):
                    condition_value = ", ".join(str(each_value) for each_value in condition_value)
                lines.append("{}    {} {} {}".format(indent, condition.get('property'), condition.get('operator'),
                                                     condition_value))

    return lines


def print_recast_rule(rule):
    rule_value = rule.get('rule_value', {})
    disabled_details = rule.get('disabled_details', {})

    click.echo("\nRecast Rule Details")
    click.echo("-----------------\n")
    click.echo("Rule Name: {}".format(rule.get('rule_name')))
    click.echo("Rule ID: {}".format(rule.get('rule_id')))
    click.echo("Description: {}".format(rule.get('description', "")))
    click.echo("Resource Type: {}".format(rule.get('resource_type')))

    click.echo("\nRule Value")
    click.echo("----------------------------\n")
    click.echo("Action: {}".format(rule_value.get('action')))
    if 'severity' in rule_value:
        click.echo("New Severity: {}".format(rule_value['severity']))
    if 'original_severity' in rule_value:
        click.echo("Original Severity: {}".format(rule_value['original_severity']))
    if 'compliance_result' in rule_value:
        click.echo("New Compliance Result: {}".format(rule_value['compliance_result']))
    if 'comment' in rule_value:
        click.echo("Comment: {}".format(rule_value['comment']))
    click.echo("False Positive: {}".format(rule_value.get('false_positive', False)))

    click.echo("\nFilter")
    click.echo("----------------------------\n")
    for line in filter_lines(rule.get('filter', {})):
        click.echo(line)

    click.echo("\nStatus")
    click.echo("----------------------------\n")
    click.echo("Expires: {}".format(rule.get('expires_at', "Never")))
    click.echo("Disabled: {}".format(disabled_details.get('disabled', False)))
    if disabled_details.get('disabled'):
        click.echo("Disabled Reason: {}".format(disabled_details.get('disabled_reason', "")))
        click.echo("Disabled At: {}".format(disabled_details.get('disabled_at', "")))
        click.echo("Disabled By: {}".format(disabled_details.get('disabled_by', "")))
    click.echo("Last Processed: {}".format(rule.get('last_processed_at', "Not processed yet")))

    click.echo("\nHistory")
    click.echo("----------------------------\n")
    click.echo("Created At: {}".format(rule.get('created_at')))
    click.echo("Created By: {}".format(rule.get('created_by')))
    click.echo("Updated At: {}".format(rule.get('updated_at', "")))
    click.echo("Updated By: {}".format(rule.get('updated_by', "")))
    click.echo()


def display_recast_rule(rule_id):
    if not valid_rule_id(rule_id):
        return

    rule = grab_recast_rule(rule_id)

    if rule:
        print_recast_rule(rule)
    else:
        click.echo("\nI couldn't find a Recast rule with the ID {}\n".format(rule_id))


def resolve_filter(named_conditions, filter_json):
    # Returns (filter, ok).  The filter is None when no filter options were used.
    custom_filter = None

    if filter_json:
        custom_filter = load_filter_json(filter_json)
        if custom_filter is None:
            return None, False

    if not named_conditions and custom_filter is None:
        return None, True

    recast_filter = build_recast_filter(named_conditions, custom_filter)
    return recast_filter, recast_filter is not None


def resolve_expiration(expires_at):
    # Returns (normalized expiration, ok)
    normalized_expiration = normalize_expires_at(expires_at)

    if normalized_expiration is None:
        click.echo("\n--expires_at must be a date like 2026-12-31 or a date-time like 2026-12-31T17:00:00Z\n")
        return None, False

    if expiration_in_the_past(normalized_expiration):
        click.echo("\n--expires_at {} is in the past.  Pick a future date.\n".format(normalized_expiration))
        return None, False

    return normalized_expiration, True


def create_recast_rule(rule_name, description, resource_type, action, severity, original_severity,
                       compliance_result, comment, false_positive, expires_at, named_conditions, filter_json):

    recast_filter, filter_ok = resolve_filter(named_conditions, filter_json)
    if not filter_ok:
        return

    normalized_expiration = None
    if expires_at:
        normalized_expiration, expiration_ok = resolve_expiration(expires_at)
        if not expiration_ok:
            return

    rule_problems = validate_recast_rule(resource_type, action, severity, original_severity,
                                         compliance_result, recast_filter)
    if rule_problems:
        report_problems(rule_problems)
        return

    rule_value = build_rule_value(action, severity, original_severity, compliance_result, comment, false_positive)
    recast_payload = build_recast_payload(rule_name, description, resource_type, rule_value, recast_filter,
                                          normalized_expiration)

    click.echo("\nCreating your {} rule in Tenable VM...".format(action))
    new_rule = request_data('POST', '/v1/recast/rules', payload=recast_payload)

    if new_rule and 'rule_id' in new_rule:
        click.echo("\nYour Recast rule was created.")
        print_recast_rule(new_rule)
        save_recast_rule_to_db(new_rule)
    else:
        click.echo("\nTenable VM did not return a new rule.  Check 'navi explore info recast' before trying "
                   "again; a 400 can mean an identical rule already exists.\n")


def update_recast_rule(rule_id, rule_name, description, action, severity, original_severity, compliance_result,
                       comment, false_positive, expires_at, no_expiration, named_conditions, filter_json,
                       disable, enable, disabled_reason):

    if not valid_rule_id(rule_id):
        return

    if disable and enable:
        click.echo("\nUse -disable or -enable, not both.\n")
        return

    if expires_at and no_expiration:
        click.echo("\nUse --expires_at or -no_expiration, not both.\n")
        return

    new_filter, filter_ok = resolve_filter(named_conditions, filter_json)
    if not filter_ok:
        return

    normalized_expiration = None
    if expires_at:
        normalized_expiration, expiration_ok = resolve_expiration(expires_at)
        if not expiration_ok:
            return

    current_rule = grab_recast_rule(rule_id)
    if not current_rule:
        click.echo("\nI couldn't find a Recast rule with the ID {}\n".format(rule_id))
        return

    current_value = current_rule.get('rule_value', {})
    current_disabled_details = current_rule.get('disabled_details', {})

    # The update endpoint expects the whole rule, so start from the current rule and
    # change only what the user asked for.  Values tied to an action are only carried
    # over when the action still uses them.
    resource_type = current_rule.get('resource_type')
    merged_action = action or current_value.get('action')

    merged_severity = severity
    if not merged_severity and merged_action == "RECAST":
        merged_severity = current_value.get('severity')

    merged_original_severity = original_severity
    if not merged_original_severity and merged_action in VULN_ACTIONS:
        merged_original_severity = current_value.get('original_severity')

    merged_compliance_result = compliance_result
    if not merged_compliance_result and merged_action == "CHANGE_RESULT":
        merged_compliance_result = current_value.get('compliance_result')

    merged_comment = comment if comment is not None else current_value.get('comment')
    merged_false_positive = false_positive if false_positive is not None else current_value.get('false_positive')

    # Any filter option replaces the whole filter
    merged_filter = new_filter if new_filter is not None else current_rule.get('filter')

    if no_expiration:
        merged_expiration = None
    else:
        merged_expiration = normalized_expiration or current_rule.get('expires_at')

    if disable:
        merged_disabled = True
    elif enable:
        merged_disabled = False
    else:
        merged_disabled = current_disabled_details.get('disabled', False)

    merged_disabled_reason = disabled_reason or current_disabled_details.get('disabled_reason')

    rule_problems = validate_recast_rule(resource_type, merged_action, merged_severity, merged_original_severity,
                                         merged_compliance_result, merged_filter)
    if rule_problems:
        report_problems(rule_problems)
        return

    rule_value = build_rule_value(merged_action, merged_severity, merged_original_severity,
                                  merged_compliance_result, merged_comment, merged_false_positive)
    recast_payload = build_recast_payload(rule_name or current_rule.get('rule_name'),
                                          description if description is not None else current_rule.get('description'),
                                          resource_type, rule_value, merged_filter, merged_expiration,
                                          merged_disabled, merged_disabled_reason)

    click.echo("\nUpdating your Recast rule in Tenable VM...")
    updated_rule = request_data('PUT', '/v1/recast/rules/{}'.format(rule_id), payload=recast_payload)

    if updated_rule and 'rule_id' in updated_rule:
        click.echo("\nYour Recast rule was updated.")
        print_recast_rule(updated_rule)
        save_recast_rule_to_db(updated_rule)
    else:
        click.echo("\nTenable VM did not confirm the update.  Use 'navi explore info recast --rule_id {}' "
                   "to check the rule.\n".format(rule_id))


def delete_recast_rule(rule_id, skip_confirmation):
    if not valid_rule_id(rule_id):
        return

    current_rule = grab_recast_rule(rule_id)
    if not current_rule:
        click.echo("\nI couldn't find a Recast rule with the ID {}\n".format(rule_id))
        return

    # Show what is about to go before deleting it - this is irreversible.
    click.echo("\nThis deletes the {} rule '{}' ({}) from Tenable VM. It cannot be undone.".format(
        current_rule.get('rule_value', {}).get('action'), current_rule.get('rule_name'), rule_id))

    if not skip_confirmation and not click.confirm("Continue?", default=False):
        click.echo("Aborted.\n")
        return

    click.echo("\nI'm deleting your Recast rule now")

    # Call the API once directly instead of using request_data: a successful delete comes back
    # with an empty body, which request_data treats as a JSON error and retries.  Repeating a
    # DELETE turns the success into 404s and the rule looks undeleted.
    try:
        delete_response = requests.delete(grab_url() + '/v1/recast/rules/{}'.format(rule_id),
                                          headers=grab_headers(), verify=True, timeout=REQUEST_TIMEOUT)
        deleted = delete_response.status_code in (200, 202, 204)
    except requests.exceptions.RequestException as delete_error:
        click.echo("\nI couldn't reach Tenable VM: {}".format(delete_error))
        deleted = False

    if deleted:
        remove_recast_rule_from_db(rule_id)
        click.echo("\nYour Recast rule was deleted.\n")
    else:
        click.echo("\nTenable VM did not confirm the delete.  Use 'navi explore info recast --rule_id {}' "
                   "to check the rule.\n".format(rule_id))
