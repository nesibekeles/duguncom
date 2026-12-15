# -*- coding: utf-8 -*-
"""
Daily key metrics for Nes Panel > Metrikler (Nes 15.12.2026).

Pulls the paid provider base from the Qlik Executive app and writes it ENCRYPTED to metrics.enc.
Runs in two places with the same code:
  - GitHub Actions (repo nesibekeles/duguncom, no PC needed): secrets QLIK_API_KEY and PANEL_PASSWORD
  - Nes's PC: qlik_api_key.txt in the root folder and 0 Nes Panel/panel_password.txt; also writes data/metrics.json

Definitions = Qlik master measures: m_provider_count, m_total_value, m_total_x, m_price_per_provider, m_price_per_x.
Team: non-venue = TES. Venue = city_team.csv (D-One dw_city_sales_team): Welcome / Pro Start / Power Start go to the
city's new_sale_team, Winner products to its renewal_team. History uses today's team split.
Sale type (Yeni / Yenileme): how the running subscription was sold, see sale_types().

A reloading Qlik app returns empty data, not errors: totals are checked, and nothing is overwritten on a bad answer.
"""
import csv
import datetime as dt
import gzip
import hashlib
import itertools
import json
import os
import re
import sys
import time

import websocket
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

HERE = os.path.dirname(os.path.abspath(__file__))
TENANT = "rx2lc2xpounq8gv.eu.qlikcloud.com"
APP = "3e66f065-9c5d-4d10-8454-9125686c72e8"
SALT = bytes.fromhex("5b1f0c9e7a3344d1a8c2e6907fd41b63")   # not a secret; the page uses the same one
ITER = 600_000
NEW_PRODUCTS = ("Welcome", "Pro Start", "Power Start")


def derive(password):
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), SALT, ITER, 32)


def encrypt(raw, password):
    iv = os.urandom(12)
    return iv + AESGCM(derive(password)).encrypt(iv, gzip.compress(raw, 9), None)


def decrypt(blob, password):
    return gzip.decompress(AESGCM(derive(password)).decrypt(blob[:12], blob[12:], None))


def from_env_or_file(env, *path):
    if os.environ.get(env):
        return os.environ[env].strip()
    p = os.path.join(HERE, *path)
    if not os.path.exists(p):
        sys.exit(f"{env} is missing")
    with open(p, encoding="utf-8") as fh:
        return fh.read().strip()


class Qlik:
    def __init__(self, key):
        key = re.search(r"ey[\w\-]+\.[\w\-]+\.[\w\-]+", key.replace("\n", "")).group(0)
        self.ws = websocket.create_connection(f"wss://{TENANT}/app/{APP}",
                                              header={"Authorization": "Bearer " + key}, timeout=180)
        self.ids = itertools.count(1)
        self.doc = self.call(-1, "OpenDoc", [APP])["qReturn"]["qHandle"]

    def call(self, handle, method, params):
        rid = next(self.ids)
        self.ws.send(json.dumps({"jsonrpc": "2.0", "id": rid, "handle": handle, "method": method, "params": params}))
        while True:
            m = json.loads(self.ws.recv())
            if m.get("id") == rid:
                if "error" in m:
                    raise RuntimeError(f"{method}: {m['error']}")
                return m["result"]

    def table(self, dims, meas):
        h = self.call(self.doc, "CreateSessionObject", [{"qInfo": {"qType": "t"}, "qHyperCubeDef": {
            "qDimensions": [{"qDef": {"qFieldDefs": [d]}, "qNullSuppression": False} for d in dims],
            "qMeasures": [{"qDef": {"qDef": m}} for m in meas],
            "qInitialDataFetch": [], "qSuppressZero": True}}])["qReturn"]["qHandle"]
        out, w = [], len(dims) + len(meas)
        while True:
            page = self.call(h, "GetHyperCubeData", ["/qHyperCubeDef", [
                {"qTop": len(out), "qLeft": 0, "qWidth": w, "qHeight": 9000 // w}]])["qDataPages"]
            rows = page[0]["qMatrix"] if page else []
            if not rows:
                return out
            out += [[c.get("qText", "") for c in r[:len(dims)]] +
                    [c["qNum"] if isinstance(c.get("qNum"), (int, float)) else 0 for c in r[len(dims):]] for r in rows]


def same_day(d, months):
    t = d.year * 12 + d.month - 1 - months
    y, m = divmod(t, 12)
    last = ((dt.date(y + (m == 11), (m + 1) % 12 + 1, 1)) - dt.timedelta(1)).day
    return dt.date(y, m + 1, min(d.day, last))


MEAS = ["Count({F} distinct provider_id)", "Sum({F} provider_monthly_value)", "Sum({F} b2b_x_count)",
        "Sum({F} is_value_present)"]


TYPES = ["Yeni", "Yenileme", "Belirsiz"]


def sale_types(q, day):
    """{(provider_id, ppp_id): 0 new / 1 renewal / 2 unknown}, from each provider's chain of subscriptions.

    New: the provider's first subscription, or a return after more than 183 days (Nes's 6-month rule). A new page of an
    existing customer is new too, unless BI says "Renewal - Added to Customer".
    Renewal: a subscription that follows another one within 183 days.
    Product change in the middle of a contract (BI status "... Product Shift"): keeps the type it had.
    Unknown: already running on the first day of the data, so how it was sold is not visible.
    """
    runs, events = {}, {}
    for ppp, pid, agr, a, b in q.table(["ppp_id", "provider_id", "customer_agreement_id"], ["Min(date)", "Max(date)"]):
        x = runs.setdefault(pid, {}).setdefault(ppp, [a, b, agr])
        x[0], x[1] = min(x[0], a), max(x[1], b)
    for pid, month, status, detail, _ in q.table(
            ["provider_id", "monthly_date", "monthly_b2b_status", "monthly_b2b_new_detail"], ["Count(monthly_date)"]):
        events.setdefault(pid, {})[month[:7]] = (status, detail)
    if len(runs) < 5000 or len(events) < 5000:
        raise RuntimeError("subscription history is incomplete (app is reloading?)")
    first = min(x[0] for r in runs.values() for x in r.values())
    out = {}
    for pid, r in runs.items():
        ev, prev, typ = events.get(pid, {}), None, None
        for ppp, (a, b, agr) in sorted(r.items(), key=lambda t: t[1][0]):
            if prev is None or a - prev[1] > 183:
                start = day(a)
                after = (start.replace(day=28) + dt.timedelta(5)).isoformat()[:7]   # BI flags a start in the next month
                added = any(ev.get(m, ("", ""))[1].startswith("Renewal") for m in (start.isoformat()[:7], after))
                typ = 2 if prev is None and a <= first else 1 if added else 0
            else:
                status = {ev.get(day(n).isoformat()[:7], ("", ""))[0] for n in (prev[1], a)}
                shift = any(s.endswith("Product Shift") for s in status)
                # the running month has no BI status yet: same contract and under 10 months = a product change
                young = agr == prev[2] and prev[1] - prev[0] < 300
                if "Renewal" in status or not (shift or young):
                    typ = 1
            out[pid, ppp] = typ
            prev = (a, b, agr)
    return out


def city_team(pw):
    """city_team.csv on Nes's PC; in the public repo only its encrypted copy city_team.enc."""
    plain, enc = os.path.join(HERE, "city_team.csv"), os.path.join(HERE, "city_team.enc")
    if os.path.exists(plain):
        raw = open(plain, "rb").read()
        if not os.path.exists(enc) or decrypt_or_none(enc, pw) != raw:
            write(enc, encrypt(raw, pw))
        return raw.decode("utf-8")
    return decrypt(open(enc, "rb").read(), pw).decode("utf-8")


def decrypt_or_none(path, pw):
    try:
        return decrypt(open(path, "rb").read(), pw)
    except Exception:
        return None


def pull(key, pw):
    q = Qlik(key)
    last = q.table([], ["Max(date)", "Min(date)"])
    if not last or not last[0][0]:
        raise RuntimeError("empty answer (app is reloading?)")
    day = lambda n: dt.date(1899, 12, 30) + dt.timedelta(int(n))
    end, start = day(last[0][0]), day(last[0][1])
    dates = {end - dt.timedelta(i) for i in range(35)} | {same_day(end, 1), same_day(end, 12)}
    m = start.replace(day=1)
    while m <= end:
        dates.add(max(m, start))
        m = (m.replace(day=28) + dt.timedelta(5)).replace(day=1)
    dates = sorted(dates)
    ct = {r["city_name"]: (r["new_sale_team"], r["renewal_team"]) for r in csv.DictReader(city_team(pw).splitlines())}

    types = sale_types(q, day)
    teams, cats, cities, products, rows, unmapped = ["SAS", "MoS", "TES"], [], [], [], [], set()

    def idx(lst, v):
        if v not in lst:
            lst.append(v)
        return lst.index(v)

    for di, d in enumerate(dates):
        F = "{<date={'%s'}>}" % d.isoformat()   # the field matches its text form only, not the day number
        meas = [x.replace("{F}", F) for x in MEAS]
        total = (q.table([], meas) or [[0, 0, 0, 0]])[0]
        got = q.table(["provider_id", "ppp_id", "provider_category_group", "provider_category_name", "city_name",
                       "product_name"], meas)
        if total[0] < 500:
            raise RuntimeError(f"{d}: only {total[0]} firms, looks like a reload")
        for k in range(4):
            if abs(sum(r[6 + k] for r in got) - total[k]) > max(1, total[k] * 1e-6):
                raise RuntimeError(f"{d}: rows do not add up to the total ({MEAS[k]})")
        agg = {}
        for pid, ppp, grp, cat, city, prod, n, val, x, pv in got:
            if grp != "Venue":
                team = "TES"
            elif city in ct:
                team = ct[city][0 if prod.startswith(NEW_PRODUCTS) else 1]
            else:
                unmapped.add(city)
                team = "SAS"
            t = agg.setdefault((di, teams.index(team), idx(cats, [grp, cat]), idx(cities, city), idx(products, prod),
                                types.get((pid, ppp), 2)), [0, 0, 0, 0])
            for k, w in enumerate((n, val, x, pv)):
                t[k] += w
        # the sale type stays last, so a page built before it still reads the other columns
        rows += [[*g[:5], int(t[0]), round(t[1]), int(t[2]), int(t[3]), g[5]] for g, t in agg.items()]
    if unmapped:
        print("cities without a team (counted as SAS):", sorted(unmapped))
    q.ws.close()
    return {"v": 1, "date": end.isoformat(), "pulled": dt.datetime.now(dt.timezone.utc).isoformat(timespec="minutes"),
            "dates": [d.isoformat() for d in dates], "teams": teams, "cats": cats, "cities": cities,
            "products": products, "types": TYPES, "rows": rows}


def write(path, blob):
    with open(path + ".tmp", "wb") as fh:
        fh.write(blob)
    os.replace(path + ".tmp", path)


def main():
    key = from_env_or_file("QLIK_API_KEY", "..", "..", "qlik_api_key.txt")
    pw = from_env_or_file("PANEL_PASSWORD", "..", "panel_password.txt")
    out = os.path.join(HERE, "metrics.enc")
    old = None
    if os.path.exists(out):
        try:
            old = json.loads(decrypt(open(out, "rb").read(), pw))
        except Exception:
            print("metrics.enc does not open with this password: writing it again")
    yesterday = (dt.datetime.now(dt.timezone(dt.timedelta(hours=3))).date() - dt.timedelta(1)).isoformat()
    if old and old["date"] >= yesterday and "--force" not in sys.argv:
        print("already up to date:", old["date"])
        return
    data = None
    for attempt in range(5):
        try:
            data = pull(key, pw)
            break
        except Exception as e:  # reload, dropped socket: wait and reconnect
            print(f"attempt {attempt + 1}: {type(e).__name__}: {e}")
            if attempt < 4:
                time.sleep(120)
    if not data:
        sys.exit("Qlik did not give a complete answer; the last good data stays")
    if old and data["date"] < old["date"]:
        sys.exit("Qlik is older than the stored data; nothing written")
    raw = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    write(out, encrypt(raw, pw))
    local = os.path.join(HERE, "..", "data")
    if os.path.exists(os.path.join(local, "store.json")):
        write(os.path.join(local, "metrics.json"), raw)
    n = [r for r in data["rows"] if r[0] == len(data["dates"]) - 1]
    print(f"{data['date']}: {len(n)} rows on the last day, {len(data['rows'])} in all, {os.path.getsize(out) // 1024} KB")
    if data["date"] < yesterday:
        print("note: Qlik has no data for yesterday yet")


if __name__ == "__main__":
    main()
