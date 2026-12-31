# -*- coding: utf-8 -*-
"""تطبيق روابط الطوبولوجيا المكتشفة على جرد الأجهزة.

انتقلت من nabd.py (تقسيم الملفات الكبيرة). حالة التطبيق تُقرأ عبر
configure(get=...) من فضاء أسماء nabd عند كل استدعاء.
"""
_GET = None


def configure(*, get):
    global _GET
    _GET = get


def _g(name):
    return _GET(name)


def topology_apply_links(links, dry_run=False):
    if not isinstance(links, list):
        return {"ok": False, "error": "links must be a list"}
    changes = []
    skipped = []
    with _g('LOCK'):
        for link in links[:500]:
            if not isinstance(link, dict):
                continue
            child = str(link.get('suggest_child') or link.get('remote_name') or '').strip()
            parent = str(link.get('suggest_parent') or link.get('local_name') or '').strip()
            parent_port = str(link.get('local_port') or '').strip()
            if not child or not parent or child not in _g('DEVS') or parent not in _g('DEVS'):
                skipped.append({"child": child, "parent": parent, "reason": "not_found"})
                continue
            if child == parent:
                skipped.append({"child": child, "parent": parent, "reason": "self"})
                continue
            dev = _g('DEVS')[child]
            cur_parent = str(dev.get('parent') or '').strip()
            cur_port = str(dev.get('parent_port') or '').strip()
            force = bool(link.get('force'))
            if cur_parent and cur_parent != parent and not force:
                skipped.append({"child": child, "parent": parent, "reason": "parent_exists"})
                continue
            if cur_parent == parent and cur_port == parent_port:
                continue
            changes.append({"child": child, "old_parent": cur_parent, "new_parent": parent,
                            "old_port": cur_port, "new_port": parent_port})
            if not dry_run:
                dev['parent'] = parent
                if parent_port:
                    dev['parent_port'] = parent_port
        if changes and not dry_run:
            with _g('CSV_LOCK'):
                rows, fields = _g('_read_csv_rows')()
                by_name = {str(r.get('name') or '').strip(): r for r in rows}
                changed_set = {c['child'] for c in changes}
                for child in changed_set:
                    dev = _g('DEVS').get(child)
                    row = by_name.get(child)
                    if not dev:
                        continue
                    if row is None:
                        row = {k: '' for k in (fields or list(_g('CSV_FIELDS')))}
                        row['name'] = dev.get('name','')
                        row['ip'] = dev.get('ip','')
                        row['kind'] = dev.get('kind','')
                        rows.append(row)
                        by_name[child] = row
                    row['parent'] = dev.get('parent','') or ''
                    row['parent_port'] = dev.get('parent_port','') or ''
                _g('_write_csv_rows')(rows, fields)
    return {"ok": True, "changes": changes, "skipped": skipped[:100], "applied": 0 if dry_run else len(changes), "dry_run": dry_run}
