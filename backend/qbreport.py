'''
    __G__ = "(G)bd249ce4"
    backend -> report
'''

from json import dumps, loads
from datetime import datetime
from os import path
from jinja2 import Template, Environment, FileSystemLoader
from shared.logger import log_string, ignore_exception
from shared.settings import defaultdb
from shared.mongodbconn import add_item_fs, find_item, put_artifact, get_task_logs
from shared.artifacts import ARTIFACT_NAMES, read_image, preview_jpeg
from shared.safefs import read_task_bytes
from shared.reachability import with_availability


def pretty_json(value):
    '''
    object to json
    '''
    # keep non-ASCII text readable (— instead of \u2014); autoescape still guards the HTML
    return dumps(value, indent=4, ensure_ascii=False)


def make_json_table(env, data, header) -> str:
    '''
    render json html table
    '''
    parsed_header = header.replace(' ', '_')
    temp = """
    <div class="tablewrapper">
    <table>
        <thead>
            <tr>
                <th colspan="1">{{ header }}</th>
            </tr>
        </thead>
        <tbody class="table-{{ parsed_header }}" style="display:none">
           {%- for row in data -%}
               <tr>
                <td><pre>{{ row | pretty_json }}</pre></td>
               </tr>
           {%- endfor -%}
        </tbody>
    </table>
    </div>"""

    result = env.from_string(temp).render(header=header, parsed_header=parsed_header, data=data)
    return result


def make_json_table_no_loop(env, data, header) -> str:
    '''
    render json html table
    '''
    parsed_header = header.replace(' ', '_')
    temp = """
    <div class="tablewrapper">
    <table>
        <thead>
            <tr>
                <th colspan="1">{{ header }}</th>
            </tr>
        </thead>
        <tbody class="table-{{ parsed_header }}" style="display:none">
               <tr>
                <td><pre>{{ data | pretty_json }}</pre></td>
               </tr>
        </tbody>
    </table>
    </div>"""

    result = env.from_string(temp).render(header=header, parsed_header=parsed_header, data=data)
    return result


def make_text_table(env, data, header) -> str:
    '''
    render text html table
    '''
    parsed_header = header.replace(' ', '_')
    temp = """
    <div class="tablewrapper">
    <table>
        <thead>
            <tr>
                <th colspan="1">{{ header }}</th>
            </tr>
        </thead>
        <tbody class="table-{{ parsed_header }}" style="display:none">
           {%- for row in data -%}
               <tr>
                <td>{{ row }}</td>
               </tr>
           {%- endfor -%}
        </tbody>
    </table>
    </div>"""

    result = env.from_string(temp).render(header=header, parsed_header=parsed_header, data=data)
    return result


def make_image_table_base64(env, data, header) -> str:
    '''
    render image inside html table
    '''
    parsed_header = header.replace(' ', '_')
    temp = """
    <div class="tablewrapper">
    <table>
        <thead>
            <tr>
                <th colspan="1">{{ header }}</th>
            </tr>
        </thead>
        <tbody class="table-{{ parsed_header }}" style="display:none">
               <tr>
                    <td><img class="fullsize" src="{{ data }}" /></td>
                </tr>
        </tbody>
    </table>
    </div>"""
    result = env.from_string(temp).render(header=header, parsed_header=parsed_header, data=data)
    return result


ENV_JINJA2 = Environment(autoescape=True, loader=FileSystemLoader('/tmp'), trim_blocks=True, lstrip_blocks=True)
ENV_JINJA2.filters['pretty_json'] = pretty_json


MAX_ANALYSIS_BYTES = 256 * 1024 * 1024


def load_tinydb(task_dir, filename):
    '''
    a sandbox's TinyDB file, parsed once. TinyDB re-reads and re-parses its whole JSON file
    on every search, so the report works on this in-memory copy instead. The file comes from
    the sandbox: it is opened without following links and its size is bounded.
    '''
    try:
        data = loads(read_task_bytes(task_dir, filename, MAX_ANALYSIS_BYTES).decode('utf-8'))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def table_rows(data, table_name):
    '''
    documents of one TinyDB table, in insertion order
    '''
    table = data.get(table_name)
    if not isinstance(table, dict):
        return []
    return [row for row in table.values() if isinstance(row, dict)]


def first_value(data, table_name, key, default=None):
    for row in table_rows(data, table_name):
        if key in row:
            return row[key]
    return default


def make_report(parsed):
    '''
    make the html table
    '''
    table = ""
    full_table = ""

    task_dir = path.join(parsed['locations']['box_output'], parsed['task'])
    analysis_data = load_tinydb(task_dir, parsed['task'] + parsed['locations']['analyzer_logs'])
    sniffer_data = load_tinydb(task_dir, parsed['task'] + parsed['locations']['sniffer_logs'])

    reachability = first_value(analysis_data, 'extracted_table', 'reachability')

    # Store each image as a binary artifact. HTML and JSON only reference it.
    present = set()
    for table_name in ('screenshot_table', 'network_table'):
        for row in table_rows(analysis_data, table_name):
            for kind in list(row):
                if kind not in ARTIFACT_NAMES:
                    continue
                with ignore_exception(Exception):
                    payload, mime = read_image(task_dir, kind, row[kind])
                    put_artifact(defaultdb['dbname'], parsed['task'], kind, payload, mime)
                    present.add(kind)
                    if kind == 'normal_image':
                        normal_png = payload
                # Old inline captures can still be processed without duplicating their bytes.
                filename, mime = ARTIFACT_NAMES[kind]
                row[kind] = {'artifact': filename, 'content_type': mime,
                             'url': f"/api/v1/tasks/{parsed['task']}/images/{kind}"}
    add_item_fs(defaultdb["dbname"], defaultdb["reportscoll"], dumps(analysis_data, ensure_ascii=False), parsed['task'], None, parsed['task'], "application/json", datetime.now())

    heuristics = first_value(analysis_data, 'extracted_table', 'ai_heuristics', {}) or {}
    cert = first_value(analysis_data, 'extracted_table', 'Certificate', {}) or {}
    dns = first_value(analysis_data, 'extracted_table', 'dns_records', []) or []

    # Build & store AI-ready multimodal summary for Playbooks & local LLMs (Gemma)
    with ignore_exception(Exception):
        if 'ai_image_jpeg' not in present and 'normal_image' in present:
            with ignore_exception(Exception):
                put_artifact(defaultdb['dbname'], parsed['task'], 'ai_image_jpeg', preview_jpeg(normal_png), 'image/jpeg')

        ai_summary_dict = {
            "task_id": parsed['task'],
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "url_analysis": {
                "submitted_url": heuristics.get('submitted_url', parsed.get('buffer', '')),
                "final_url": heuristics.get('final_url', parsed.get('buffer', '')),
                "initial_domain": heuristics.get('initial_domain', parsed.get('domain', '')),
                "final_domain": heuristics.get('final_domain', parsed.get('domain', '')),
                "redirected": heuristics.get('redirected', False),
                "is_punycode_homograph": heuristics.get('is_punycode', False)
            },
            "page_content": {
                "page_title": heuristics.get('page_title', ''),
                "has_password_field": heuristics.get('has_password_field', False),
                "password_field_count": heuristics.get('password_field_count', 0),
                "has_credential_inputs": heuristics.get('has_credential_inputs', False),
                "has_credit_card_inputs": heuristics.get('has_credit_card_inputs', False),
                "form_action_targets": heuristics.get('form_actions', []),
                "detected_brands": heuristics.get('detected_brands', []),
                "brand_domain_mismatch": heuristics.get('brand_domain_mismatch', False),
                "takedown_notice": heuristics.get('takedown_notice')
            },
            "ssl_certificate": {
                "issuer": [list(x.values())[0] for x in cert.get('Issuer', []) if isinstance(x, dict)] or cert.get('Issuer', ''),
                "subject": [list(x.values())[0] for x in cert.get('Subjects', []) if isinstance(x, dict)] or cert.get('Subjects', ''),
                "valid_from": cert.get('Valid From', ''),
                "valid_until": cert.get('Valid Until', ''),
                "expired": cert.get('Expired', False)
            },
            "dns_records": dns,
            "threat_indicators": heuristics.get('threat_indicators', []),
            "reachability": reachability,
            "screenshot_url": f"/api/v1/tasks/{parsed['task']}/screenshot"
        }
        if heuristics.get('blocked_redirect'):
            ai_summary_dict["url_analysis"]["blocked_redirect"] = heuristics['blocked_redirect']
        with_availability(ai_summary_dict)
        add_item_fs(defaultdb["dbname"], defaultdb["reportscoll"], dumps(ai_summary_dict, ensure_ascii=False), parsed['task'], None, parsed['task'], "application/json; type=ai_summary", datetime.now())
        log_string("Saved AI multimodal summary to GridFS", task=parsed['task'])

    # Interactive widget renders above the screenshot.
    if parsed.get('interactive'):
        table += "<!--INTERACTIVE_INTRO-->"

    images = [('normal_image', 'Screenshot'), ('full_image', 'Full Screenshot'), ('circular_layout', 'Network Graph')]
    for kind, header in images:
        if kind in present:
            table += make_image_table_base64(ENV_JINJA2, f"/api/v1/tasks/{parsed['task']}/images/{kind}", header)
            log_string("Parsed {}".format(header.lower()), task=parsed['task'])

    sections = [('dns_records', 'DNS Records'), ('Request_Headers', 'Request Headers'),
                ('Response_Headers', 'Response Headers'), ('Certificate', 'Certificate')]
    for key, header in sections:
        value = first_value(analysis_data, 'extracted_table', key)
        if value:
            table += make_json_table_no_loop(ENV_JINJA2, value, header)

    words = [row for row in table_rows(analysis_data, 'words_table') if 'all_words' in row]
    if words:
        table += make_json_table_no_loop(ENV_JINJA2, words, "OCR Words")

    for key, header in [('extracted_links', 'Extracted links'), ('extracted_scripts', 'Extracted scripts'),
                        ('ai_heuristics', 'Security & Phishing Heuristics')]:
        value = first_value(analysis_data, 'extracted_table', key)
        if value:
            table += make_json_table_no_loop(ENV_JINJA2, value, header)

    browser_rows = table_rows(analysis_data, 'analyzer_table')
    if browser_rows:
        table += make_json_table(ENV_JINJA2, browser_rows, "Browser")

    sniffer_rows = table_rows(sniffer_data, 'sniffer_table')
    if sniffer_rows:
        table += make_json_table_no_loop(ENV_JINJA2, sniffer_rows, "Sniffer")

    if parsed.get('interactive'):
        vnc_port = int(parsed.get('vnc_port', 6080) or 6080)
        widget_html = f"""
        <style>
            .up-interactive-widget {{
                margin: 0 0 24px 0;
                border: 1px solid rgba(124,140,248,0.35);
                border-radius: 12px;
                background: #111420;
                box-shadow: 0 6px 24px rgba(0,0,0,0.4);
                overflow: hidden;
            }}
            .up-interactive-header {{
                display: flex;
                justify-content: space-between;
                align-items: center;
                padding: 10px 16px;
                background: #171b2e;
                border-bottom: 1px solid rgba(124,140,248,0.2);
                flex-wrap: wrap;
                gap: 10px;
            }}
            .up-iw-live-badge {{
                display: inline-flex;
                align-items: center;
                gap: 8px;
                color: #e2e8f0;
                font-weight: 600;
                font-size: 13px;
            }}
            .up-iw-live-dot {{
                width: 10px;
                height: 10px;
                border-radius: 50%;
                background: #22c55e;
                box-shadow: 0 0 0 3px rgba(34, 197, 94, 0.3);
                animation: up-iw-pulse 2s infinite;
            }}
            @keyframes up-iw-pulse {{
                0% {{ box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.5); }}
                70% {{ box-shadow: 0 0 0 8px rgba(34, 197, 94, 0); }}
                100% {{ box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }}
            }}
            .up-interactive-actions {{
                display: inline-flex;
                align-items: center;
                gap: 8px;
            }}
            .up-iw-btn-primary, .up-iw-btn-secondary, .up-iw-btn-danger {{
                display: inline-flex;
                align-items: center;
                gap: 5px;
                font-family: inherit;
                font-size: 12px;
                font-weight: 600;
                padding: 6px 12px;
                border-radius: 6px;
                border: none;
                cursor: pointer;
                transition: all .15s ease-in-out;
                text-decoration: none;
            }}
            .up-iw-btn-primary {{ background: #6366f1; color: #fff; }}
            .up-iw-btn-primary:hover {{ background: #4f46e5; }}
            .up-iw-btn-secondary {{ background: #334155; color: #cbd5e1; }}
            .up-iw-btn-secondary:hover {{ background: #475569; color: #fff; }}
            .up-iw-btn-danger {{ background: #ef4444; color: #fff; }}
            .up-iw-btn-danger:hover {{ background: #dc2626; }}
            .up-vnc-frame-container {{
                position: relative;
                width: 100%;
                aspect-ratio: 1280 / 720;  /* the sandbox display: noVNC fills it without grey bands */
                background: #000;
            }}
            .up-vnc-frame-container iframe {{
                width: 100%;
                height: 100%;
                border: none;
                display: block;
            }}
            .up-session-ended-box {{
                display: flex;
                flex-direction: column;
                align-items: center;
                justify-content: center;
                min-height: 0;
                background: #090d16;
                color: #94a3b8;
                text-align: center;
                padding: 32px 20px;
            }}
            .up-session-ended-icon {{
                width: 54px;
                height: 54px;
                border-radius: 50%;
                background: rgba(99, 102, 241, 0.15);
                border: 2px solid #6366f1;
                color: #818cf8;
                display: flex;
                align-items: center;
                justify-content: center;
                font-size: 24px;
                margin-bottom: 14px;
            }}
        </style>

        <div class="up-interactive-widget" id="interactive-widget" data-task="{parsed['task']}" data-port="{vnc_port}">
            <div class="up-interactive-header">
                <div class="up-iw-live-badge">
                    <span class="up-iw-live-dot" id="live-indicator-dot"></span>
                    <span id="live-status-title">Live Interactive Browser (30 FPS &bull; 1280&times;720)</span>
                    <span id="live-session-info" style="color: #94a3b8; font-weight: normal; font-size: 12px; margin-left: 6px;">
                        Direct navigation: scroll, click, and type in real time
                    </span>
                </div>
                <div class="up-interactive-actions" id="interactive-actions">
                    <button type="button" class="up-iw-btn-secondary" id="btn-fullscreen">⛶ Fullscreen</button>
                    <a href="#" target="_blank" class="up-iw-btn-secondary" id="btn-newtab">⎘ Open in New Tab</a>
                    <button type="button" class="up-iw-btn-danger" id="btn-finish">✓ Finish Session</button>
                </div>
            </div>
            <div class="up-vnc-frame-container" id="vnc-container">
                <iframe id="novnc-frame" allow="fullscreen; clipboard-read; clipboard-write"></iframe>
            </div>
        </div>

        """

        table = table.replace("<!--INTERACTIVE_INTRO-->", widget_html)

    all_logs = find_item(defaultdb["dbname"], defaultdb["taskdblogscoll"], {'task': parsed['task']}) or {'logs': []}
    if all_logs:
        all_logs['logs'] = get_task_logs(defaultdb['dbname'], parsed['task'], parsed.get('owner_id'), all_logs.get('logs') or [])
        full_table = make_text_table(ENV_JINJA2, all_logs['logs'], "Logs")
        log_string("Adding logs", task=parsed['task'])

    full_table += table
    if len(full_table) == 0:
        full_table = "Error"

    with open("template.html") as file:
        rendered = Template(file.read()).render(title=parsed['task'], content=full_table)
        temp_id = add_item_fs(defaultdb["dbname"], defaultdb["reportscoll"], rendered, parsed['task'],
                              {'artifact_references': True}, parsed['task'], "text/html", datetime.now())

    temp_id = add_item_fs(defaultdb["dbname"], defaultdb["taskfileslogscoll"], "\n".join(all_logs['logs']), "log", None, parsed['task'], "text/plain", datetime.now())
    return reachability
