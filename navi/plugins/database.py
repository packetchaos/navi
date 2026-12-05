import sqlite3
from sqlite3 import Error
import click
import re


def regexp(pattern, string):
    if string is None:
        return False
    return re.search(pattern, string) is not None


def new_db_connection(db_file):
    # create a connection to our database
    conn = None
    try:
        # A database file will be created if one doesn't exist
        conn = sqlite3.connect(db_file, timeout=10.0)
    except Error as E:
        click.echo(E)
    return conn


def create_table(conn, table_information):
    try:
        c = conn.cursor()
        c.execute('pragma journal_mode=wal;')
        c.execute(table_information)
    except Error as e:
        click.echo(e)


def db_query(statement, params=None):
    # 'params' is an optional tuple bound to '?' placeholders so callers can keep user-supplied
    # values out of the SQL text. Existing callers that pass a fully formatted statement still work.
    try:
        database = r"navi.db"
        query_conn = new_db_connection(database)
        with query_conn:
            query_conn.create_function("REGEXP", 2, regexp)
            cur = query_conn.cursor()
            cur.execute('pragma journal_mode=wal;')
            cur.execute('pragma cache_size=-1000000;')
            cur.execute('PRAGMA synchronous = OFF;')
            cur.execute('pragma threads=16;')
            cur.execute('PRAGMA temp_store = MEMORY;')
            cur.execute('PRAGMA max_page_count = 2147483646;')
            cur.execute(statement, tuple(params) if params else ())

            data = cur.fetchall()

        query_conn.close()
        return data
    except Error as e:
        click.echo("\nDB ERROR:")
        click.echo("The SQL statement: {}\nCreated the following error: {}\n".format(statement, e))
        # Return an empty result so callers iterating the result don't crash on None
        return []


def db_query_json_file(table_name, chunk_size, output_dir, new_directory):
    import json
    import math
    import os
    try:
        try:
            os.mkdir(new_directory)
        except FileExistsError:
            pass
        database = r"navi.db"
        query_conn = new_db_connection(database)
        with query_conn:
            query_conn.create_function("REGEXP", 2, regexp)
            cur = query_conn.cursor()
            cur.execute('pragma journal_mode=wal;')
            cur.execute('PRAGMA synchronous = OFF;')
            cur.execute('pragma threads=16;')
            cur.execute('PRAGMA temp_store = MEMORY;')
            cur.execute(f"SELECT COUNT(*) FROM {table_name}")
            total_rows = cur.fetchone()[0]

            # Calculate number of iterations
            total_iterations = math.ceil(total_rows / chunk_size)
            print(f"Total rows: {total_rows}, Total files to create: {total_iterations}")

            for i in range(total_iterations):
                offset = i * chunk_size
                # Query data with LIMIT and OFFSET
                query = f"SELECT * FROM {table_name} LIMIT {chunk_size} OFFSET {offset}"
                cur.execute(query)
                rows = cur.fetchall()

                # Get column names for creating JSON objects
                columns = [desc[0] for desc in cur.description]
                data = []
                for row in rows:
                    data.append(dict(zip(columns, row)))

                # Define output filename (iteration number + 1 for 1-based indexing)
                filename = f"{output_dir}/{i + 1}.json"
                with open(filename, 'w') as f:
                    json.dump(data, f, indent=4)

                print(f"Created file: {filename} with {len(rows)} rows")

        query_conn.close()

    except Error as e:
        click.echo("\nDB ERROR:")
        click.echo(e)


def get_last_update_id():
    database = r"navi.db"
    conn = new_db_connection(database)
    try:
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT update_id from diff;")
            data = cur.fetchall()

            new_id = len(data) + 1
    except Error:
        new_id = 1
    return new_id


def insert_update_info(conn, diff):
    sql = '''INSERT or IGNORE into diff(update_id, timestamp, days, update_type, exid) VALUES(?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, diff)


def insert_scan_data(conn, scan_data):
    sql = '''INSERT or REPLACE into scan_data(
                                              asset_uuid, 
                                              scan_name, 
                                              scan_policy, 
                                              scanner_ip, 
                                              scan_time, 
                                              max_chunks,
                                              max_hosts, 
                                              scan_minutes, 
                                              round_trip_time) VALUES(?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, scan_data)


def insert_compliance(conn, compliance):
    sql = '''INSERT or REPLACE into compliance(
                                              asset_uuid, 
                                              actual_value, 
                                              audit_file, 
                                              check_id, 
                                              check_info, 
                                              check_name,
                                              expected_value, 
                                              first_seen, 
                                              last_seen, 
                                              plugin_id, 
                                              reference, 
                                              see_also, 
                                              solution, 
                                              status) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, compliance)


def insert_zipper(conn, zipper):
    sql = '''INSERT or IGNORE into zipper(
                                          plugin_id,
                                          epss_value) VALUES(?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, zipper)


def insert_assets(conn, assets):
    sql = '''INSERT or REPLACE into assets(
                                          ip_address, 
                                          hostname, 
                                          fqdn, 
                                          uuid, 
                                          first_found, 
                                          last_found, 
                                          operating_system,
                                          mac_address,
                                          netbios_names, 
                                          agent_uuid, 
                                          last_licensed_scan_date, 
                                          network, 
                                          acr, 
                                          aes, 
                                          aws_id,
                                          aws_ec2_instance_state,
                                          aws_ec2_name,
                                          aws_ec2_region,
                                          aws_availability_zone,
                                          gcp_instance_id,
                                          gcp_project_id,
                                          gcp_zone,
                                          azure_location,
                                          azure_resource_group,
                                          azure_resource_id,
                                          azure_subscription_id,
                                          azure_type,
                                          azure_vm_id,
                                          url) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, assets)


def insert_tone_assets(conn, tone_assets):
    one_sql = '''INSERT or REPLACE into tone_assets(
                                                acr,
                                                aes,
                                                asset_class,
                                                asset_id,
                                                asset_name,
                                                cloud_id_name,
                                                created_at,
                                                critical_vuln_count,
                                                critical_weakness_count,
                                                entitlement_count,
                                                exposure_classes,
                                                first_observed_at,
                                                fqdns,
                                                high_vuln_count,
                                                high_weakness_count,
                                                is_licensed,
                                                last_licensed_at,
                                                last_observed_at,
                                                last_updated,
                                                license_expires_at,
                                                low_vuln_count,
                                                low_weakness_count,
                                                medium_vuln_count,
                                                medium_weakness_count,
                                                sensors,
                                                sources,
                                                tag_count,
                                                tag_ids,
                                                tenable_uuid,
                                                total_weakness_count,
                                                host_name,
                                                ipv4_addresses,
                                                ipv6_addresses,
                                                operating_systems,
                                                external_identifier,
                                                external_tags,
                                                mac_addresses,
                                                custom_attributes,
                                                total_finding_count
                                                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                                                ?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(one_sql, tone_assets)


def insert_agents(conn, agents):
    sql = '''INSERT or IGNORE into agents(
                                          asset_uuid,
                                          agent_id, 
                                          agent_uuid, 
                                          hostname, 
                                          platform, 
                                          ip_address, 
                                          last_scanned,
                                          groups, 
                                          plugin_feed_id,
                                          core_build, 
                                          core_version, 
                                          linked_on, 
                                          last_connect, 
                                          status, 
                                          network_uuid, 
                                          network_name,
                                          health_score,
                                          health_state) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, agents)


def insert_certificates(conn, certs):
    sql = '''INSERT or IGNORE into certs(
                                        asset_uuid,
                                        subject_name,  
                                        country,  
                                        state_province,  
                                        locality,  
                                        organization,  
                                        common_name,  
                                        issuer_name,  
                                        organization_unit,  
                                        serial_number,  
                                        version,  
                                        signature_algorithm,  
                                        not_valid_before,  
                                        not_valid_after,    
                                        algorithm,  
                                        key_length,  
                                        signature_length) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, certs)


def insert_tags(conn, tags):
    sql = '''INSERT or IGNORE into tags(tag_id, asset_uuid, asset_ip, tag_key, tag_uuid, tag_value, tag_added_date)
     VALUES(?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, tags)


def insert_tag_rules(conn, tag_rules):
    sql = '''INSERT or IGNORE into tagrules(category_uuid, key, value_uuid, value, description, access, filters)
     VALUES(?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, tag_rules)


def insert_software(conn, software):
    sql = '''INSERT or IGNORE into software(software_string, asset_uuid) VALUES(?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, software)


def insert_cpes(conn, software):
    sql = '''INSERT or IGNORE into cpes(asset_uuid, cpe_string) VALUES(?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    #cur.execute(sql, software)
    cur.executemany(sql, software)


def drop_tables(conn, table):
    try:
        drop_table = '''DROP TABLE {}'''.format(table)
        cur = conn.cursor()
        cur.execute('pragma journal_mode=wal;')
        cur.execute(drop_table)
    except Error:
        pass


def insert_recast(conn, recast):
    recast_sql = '''INSERT or REPLACE into recast(
                            rule_id,
                            rule_name,
                            description,
                            resource_type,
                            action,
                            severity,
                            original_severity,
                            compliance_result,
                            comment,
                            false_positive,
                            filter,
                            plugin_id,
                            cves,
                            expires_at,
                            disabled,
                            disabled_reason,
                            disabled_at,
                            disabled_by,
                            created_by,
                            created_at,
                            updated_by,
                            updated_at,
                            last_processed_at,
                            container_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(recast_sql, recast)


def insert_vulns(conn, vulns):
    sql = '''INSERT or REPLACE into vulns(
                            finding_id,
                            asset_ip, 
                            asset_uuid, 
                            asset_hostname, 
                            first_found, 
                            last_found, 
                            output, 
                            plugin_id, 
                            plugin_name, 
                            plugin_family, 
                            port,
                            protocol, 
                            severity, 
                            scan_completed, 
                            scan_started, 
                            scan_uuid, 
                            schedule_id, 
                            state,
                            cves,
                            score,
                            exploit,
                            xrefs,
                            synopsis,
                            solution,
                            version, 
                            description, 
                            OSes,
                            url,
                            severity_modification_type,
                            original_severity,
                            recast_reason,
                            recast_rule_uuid) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''

    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    #cur.execute(sql, vulns)
    cur.executemany(sql, vulns)


def insert_tone_findings(conn, tone_findings):
    sql = '''INSERT or REPLACE into tone_findings(
                            asset_id,
                            finding_id,
                            state,
                            last_updated,
                            first_observed_at,
                            last_observed_at,
                            last_fixed_at,
                            port,
                            protocol,
                            cpes,
                            finding_parent_detection_id,
                            finding_detection_id,
                            finding_provider_code,
                            finding_product_code,
                            finding_provider_detection_id,
                            finding_detection_code,
                            finding_detection_version,
                            finding_detection_variant,
                            finding_detection_sub_category,
                            finding_resource_type,
                            finding_detection_family,
                            finding_detection_type,
                            finding_intel_type,
                            finding_name,
                            finding_synopsis,
                            finding_description,
                            finding_solution,
                            finding_script_file_name,
                            finding_exploit_maturity,
                            finding_detection_published_at,
                            finding_vuln_published_at,
                            finding_patch_published_at,
                            finding_first_covered_at,
                            finding_first_functional_exploit_at,
                            finding_first_poc_at,
                            finding_cisa_kev_added_date,
                            finding_cisa_kev_due_date,
                            finding_epss_scored_at,
                            finding_severity_driver,
                            finding_severity,
                            finding_severity_level,
                            finding_risk_factor,
                            finding_risk_severity_level,
                            finding_vpr_score,
                            finding_vpr2_score,
                            finding_vpr_risk_factor,
                            finding_vpr_severity_level,
                            finding_exploitability_ease_code,
                            finding_exploitability_ease,
                            finding_cvss2_source,
                            finding_cvss2_base_score,
                            finding_cvss2_base_vector,
                            finding_cvss2_temporal_score,
                            finding_cvss2_temporal_vector,
                            finding_cvss3_source,
                            finding_cvss3_base_score,
                            finding_cvss3_base_vector,
                            finding_cvss3_temporal_score,
                            finding_cvss3_temporal_vector,
                            finding_cvss4_source,
                            finding_cvss4_score,
                            finding_cvss4_vector,
                            finding_cvss4_threat_metrics,
                            finding_epss_score,
                            finding_epss_percentile,
                            finding_stig_severity,
                            finding_is_security_control,
                            finding_is_deprecated,
                            finding_cves,
                            finding_cwes,
                            finding_metadata_file_name,
                            asset_name,
                            asset_class,
                            acr,
                            aes,
                            is_licensed,
                            total_finding_count,
                            fixed_finding_count,
                            sensor_type,
                            calculated_sla,
                            calculated_sla_result,
                            recasted_severity
                            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,
                            ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''

    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    # cur.execute(sql, tone_findings)
    cur.executemany(sql, tone_findings)


def insert_apps(conn, apps):
    sql = '''INSERT or IGNORE into apps(
             name,
             uuid, 
             target, 
             scan_completed_time,
             pages_crawled,
             requests_made, 
             critical_count,
             high_count,
             medium_count,
             low_count, 
             info_count,
             owasp,
             tech_list,
             config_id,
             notes,
             asset_uuid)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, apps)


def insert_fixed(conn, fixed):
    sql = '''INSERT or IGNORE into fixed(
                            asset_uuid, 
                            output, 
                            plugin_id, 
                            plugin_name, 
                            port,
                            first_found,
                            last_fixed,
                            last_found,
                            severity,
                            delta,
                            pass_fail,
                            state,
                            special_url
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)'''

    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, fixed)


def insert_findings(conn, findings):
    sql2 = '''INSERT or IGNORE into findings(
            scan_uuid,
            name,
            cves,
            description, 
            family, 
            output,
            owasp,
            payload,
            plugin_id,
            plugin_mod_date,
            plugin_pub_date,
            proof,
            request_headers,
            response_headers,
            risk_factor,
            solution,
            url,
            xrefs,
            see_also)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)'''
    cur2 = conn.cursor()
    cur2.execute('pragma journal_mode=wal;')
    cur2.execute(sql2, findings)


def insert_epss(conn2, epss_data):
    sql_epss = '''INSERT or IGNORE into epss(
                            cve,
                            epss_value,
                            percentile) VALUES(?,?,?)'''
    epss_cur = conn2.cursor()
    epss_cur.execute('pragma journal_mode=wal;')
    epss_cur.execute(sql_epss, epss_data)


def insert_vuln_router(conn2, route_data):
    sql_router = '''INSERT or IGNORE into vuln_route(
                            route_id,
                            app_name,
                            plugin_list,
                            total_vulns,
                            vuln_type) VALUES(?,?,?,?,?)'''
    epss_cur = conn2.cursor()
    epss_cur.execute('pragma journal_mode=wal;')
    epss_cur.execute(sql_router, route_data)


def insert_sla_data(conn, sla_info):
    sql = '''INSERT or IGNORE into sla(critical, high, medium, low) VALUES(?,?,?,?)'''
    sla_cur = conn.cursor()
    sla_cur.execute(sql, sla_info)


def insert_vuln_paths(conn2, path_data):
    sql_router = '''INSERT or IGNORE into vuln_paths(
                            path_id,
                            plugin_id,
                            path,
                            asset_uuid,
                            finding_id) VALUES(?,?,?,?,?)'''
    epss_cur = conn2.cursor()
    epss_cur.execute('pragma journal_mode=wal;')
    epss_cur.execute(sql_router, path_data)


def insert_plugins(conn, exploit_data):
    # Upsert: a plugin already in navi.db keeps its row, but its date columns are
    # refreshed when Tenable sends a real value (blank/None never overwrites a date).
    sql_plugins = '''INSERT into plugins(
                     plugin_id,
                     severity,
                     cves,
                     vpr_score,
                     exploit_available,
                     xrefs,
                     see_also,
                     cvss3_base_score,
                     cvss3_temporal_score,
                     cvss_base_score,
                     solution,
                     description,
                     publication_date,
                     patch_publication_date,
                     exploit_framework_canvas,
                     exploit_framework_core,
                     exploit_framework_d2_elliot,
                     exploit_framework_exploithub,
                     exploit_framework_metasploit,
                     exploitability_ease,
                     exploited_by_malware,
                     exploited_by_nessus,
                     has_patch,
                     has_workaround,
                     in_the_news,
                     modification_date,
                     name,
                     risk_factor,
                     threat_intensity_last28,
                     threat_sources_last28,
                     cvss_impact_score_predicted,
                     cvss3_impact_score,
                     lower_bound,
                     upper_bound,
                     vpr_updated,
                     cpe,
                     url,
                     vuln_publication_date
                     ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(plugin_id) DO UPDATE SET
                     publication_date = COALESCE(NULLIF(NULLIF(TRIM(excluded.publication_date), ''), 'None'), publication_date),
                     patch_publication_date = COALESCE(NULLIF(NULLIF(TRIM(excluded.patch_publication_date), ''), 'None'), patch_publication_date),
                     vuln_publication_date = COALESCE(NULLIF(NULLIF(TRIM(excluded.vuln_publication_date), ''), 'None'), vuln_publication_date)'''
    exploit_cur = conn.cursor()
    exploit_cur.execute('pragma journal_mode=wal;')
    #exploit_cur.execute(sql_plugins, exploit_data)
    exploit_cur.executemany(sql_plugins, exploit_data)


def insert_rules(conn, rules):
    sql = '''INSERT or IGNORE into rules(
                            ROWID, 
                            category,
                            value,
                            description,
                            method,
                            method_text,
                            option_one,
                            option_text, 
                            option_two,
                            option_three,
                            run_date,
                            magic_url
    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)'''

    cur = conn.cursor()
    cur.execute('pragma journal_mode=wal;')
    cur.execute(sql, rules)
