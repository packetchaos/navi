import requests
import click
from sqlite3 import Error
from json import JSONDecodeError
from .database import new_db_connection
from .key_store import load_keys, require_keys, warn_once, KeyDecryptionError
from tenable.io import TenableIO
import time

# (connect, read) timeout for every request navi makes. Without one, a stalled server
# hangs the CLI - and the navi-mcp server wrapping it - forever.
REQUEST_TIMEOUT = (10, 300)


def navi_version():
    return "navi-8.9.1"


def tenb_connection():
    try:
        keys = load_keys()
    except KeyDecryptionError as err:
        warn_once(err)
        return None
    except Error:
        return None
    if not keys:
        return None
    access_key, secret_key = keys

    # Check for custom URL
    try:
        database = r"navi.db"
        conn = new_db_connection(database)
        with conn:
            cur = conn.cursor()
            cur.execute("SELECT * from url;")
            url_rows = cur.fetchall()
        url = url_rows[0][1]
        return TenableIO(access_key, secret_key, url=url, vendor='Casey Reid',
                         product='navi', build=navi_version())
    except (Error, IndexError):
        return TenableIO(access_key, secret_key, vendor='Casey Reid', product='navi', build=navi_version())


def grab_url():
    database = r"navi.db"
    conn = new_db_connection(database)
    with conn:
        cur = conn.cursor()
        try:
            cur.execute("SELECT * from url;")
            rows = cur.fetchall()
            url = rows[0][1]
        except Error:
            url = 'https://cloud.tenable.com'
    return url


def grab_headers():
    access_key, secret_key = require_keys()
    return {'Content-type': 'application/json', 'user-agent': navi_version(),
            'X-ApiKeys': 'accessKey=' + access_key + ';secretKey=' + secret_key}


def request_no_response(method, url_mod, **kwargs):

    # set the Base URL
    url = grab_url()  # "https://cloud.tenable.com"

    # check for params and set to None if not found
    try:
        params = kwargs['params']
    except KeyError:
        params = None

    # check for a payload and set to None if not found
    try:
        payload = kwargs['payload']
    except KeyError:
        payload = None

    try:
        r = requests.request(method, url + url_mod, headers=grab_headers(), params=params, json=payload,
                             verify=True, timeout=REQUEST_TIMEOUT)
        if r.status_code == 200:
            click.echo("Success!\n")
        elif r.status_code == 204:
            click.echo("Success!\n")
        elif r.status_code == 404:
            click.echo('\nCheck your query...{}'.format(r))
        elif r.status_code == 429:
            click.echo("\nToo many requests at a time...\n {}".format(r))
        elif r.status_code == 400:
            click.echo("\nCheck your params.  Password complexity is the most common issue\n{}".format(r))
            click.echo()
        else:
            click.echo("Something went wrong...Don't be trying to hack me now {}".format(r))
    except ConnectionError:
        click.echo("Check your connection...You got a connection error")


def request_data(method, url_mod, **kwargs):

    # set the Base URL
    url = grab_url()  # "https://cloud.tenable.com"

    # check for params and set to None if not found
    try:
        params = kwargs['params']
    except KeyError:
        params = None

    # check for a payload and set to None if not found
    try:
        payload = kwargs['payload']
    except KeyError:
        payload = None

    # Retry the download three times
    for x in range(1, 4):
        # Small pause between retries
        time.sleep(2.5)
        try:
            r = requests.request(method, url + url_mod, headers=grab_headers(),
                                 params=params, json=payload, verify=True,
                                 timeout=REQUEST_TIMEOUT)
            if r.status_code == 200:
                return r.json()

            if r.status_code == 202:
                # This response is for some successful posts.
                click.echo("\nSuccess!\n")
                break
            elif r.status_code == 404:
                click.echo('\nCheck your query...I can\'t find what you\'re looking for {}'.format(r))
                return r.json()
            elif r.status_code == 429:
                click.echo("\nToo many requests at a time...\n{}".format(r))
                continue
            elif r.status_code == 400:
                click.echo("\nThe object you tried to create may already exist or is processing; "
                           "Wait 60secs and try again\n")
                click.echo("If you are changing scan ownership, there is a bug where 'empty' scans won't be moved")
                click.echo(r.request)
                click.echo(r.headers)
                click.echo(r.reason)
                break
            elif r.status_code == 403:
                click.echo("{}\n{}".format(r.request, r.headers))
                click.echo("\nYou are not authorized! You need to be an admin\n{}".format(r))
                break
            elif r.status_code == 409:
                click.echo("API Returned 409\n If you are changing permissions, "
                           "it could indicate a duplicate request\n")
                break
            elif r.status_code == 504:
                click.echo("\nOne of the Threads had an issue during download...Retrying...\n "
                           "If got this error while importing assets you may not have proper permissions{}".format(r))
                continue
            else:
                click.echo("Something went wrong...Don't be trying to hack me now {}".format(r))
                click.echo(r.request)
                click.echo(r.headers)
                click.echo(r.reason)
                continue
        except (ConnectionError, ConnectionResetError, ConnectionAbortedError, ConnectionRefusedError):
            click.echo("Check your connection...You got a connection error. Retying")
            continue
        except JSONDecodeError:
            click.echo("Download Error or User enabled / Disabled ")
            continue
        except requests.exceptions.ChunkedEncodingError:
            click.echo("Data error. Retrying")
            continue


def request_xml(method, url_mod, **kwargs):
    def grab_xml_headers():
        access_key, secret_key = require_keys()
        return {'Content-type': 'text/xml', 'user-agent': navi_version(),
                'X-ApiKeys': 'accessKey=' + access_key + ';secretKey=' + secret_key}
    # set the Base URL
    url = grab_url()  # "https://cloud.tenable.com"

    # check for params and set to None if not found
    try:
        params = kwargs['params']
    except KeyError:
        params = None

    # check for a payload and set to None if not found
    try:
        payload = kwargs['payload']
    except KeyError:
        payload = None

    # Retry the download three times
    for x in range(1, 3):
        # Small pause between retries
        time.sleep(2.5)
        try:
            r = requests.request(method, url + url_mod, headers=grab_xml_headers(),
                                 params=params, json=payload, verify=True,
                                 timeout=REQUEST_TIMEOUT)
            if r.status_code == 200:
                return r.text

            if r.status_code == 202:
                # This response is for some successful posts.
                click.echo("\nSuccess!\n")
                break
            elif r.status_code == 404:
                click.echo('\nCheck your query...I can\'t find what you\'re looking for {}'.format(r))
                return r.text
            elif r.status_code == 429:
                click.echo("\nToo many requests at a time...\n{}".format(r))
                continue
            elif r.status_code == 400:
                click.echo("\nThe object you tried to create may already exist\n")
                click.echo("If you are changing scan ownership, there is a bug where 'empty' scans won't be moved")
                click.echo(r.request)
                click.echo(r.headers)
                click.echo(r.reason)
                break
            elif r.status_code == 403:
                click.echo("\nYou are not authorized! You need to be an admin\n{}".format(r))
                break
            elif r.status_code == 409:
                click.echo("API Returned 409\n If you are changing permissions, "
                           "it could indicate a duplicate request\n")
                break
            elif r.status_code == 504:
                click.echo("\nOne of the Threads had an issue during download...Retrying...\n "
                           "If got this error while importing assets you may not have proper permissions{}".format(r))
                continue
            else:
                click.echo("Something went wrong...Don't be trying to hack me now {}".format(r))
                click.echo(r.request)
                click.echo(r.headers)
                click.echo(r.reason)
                continue
        except ConnectionError:
            click.echo("Check your connection...You got a connection error. Retying")
            continue
        except JSONDecodeError:
            click.echo("Download Error or User enabled / Disabled ")
            continue
