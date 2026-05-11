import requests
import datetime
import os
import pandas as pd
import time

API_KEY = ""  # <-- Add your VirusTotal Intelligence API key here


# -----------------------------------------------------------
# CONFIG (IMPORTANT FOR YOUR QUOTA)
# -----------------------------------------------------------
MAX_API_CALLS = 10   # 10 calls × 300 = ~3000 samples
SLEEP_BETWEEN_CALLS = 1


# -----------------------------------------------------------
# TIME WINDOW (UTC)
# -----------------------------------------------------------
now_utc = datetime.datetime.now(datetime.timezone.utc)

yesterday_utc = (now_utc - datetime.timedelta(days=1)).replace(
    hour=0, minute=0, second=0, microsecond=0
)
today_utc = now_utc.replace(
    hour=0, minute=0, second=0, microsecond=0
)

yesterday_str = yesterday_utc.strftime("%Y-%m-%d")
today_str = today_utc.strftime("%Y-%m-%d")

print(f"[+] Using UTC range: {yesterday_str} → {today_str}")

fs_filter = f"fs:{yesterday_str}+ fs:{today_str}-"


# -----------------------------------------------------------
# BUILD QUERY (FIXED SIZE FILTER)
# -----------------------------------------------------------
query = (
    f"(p:5+ p:25-) AND "
    f"NOT tag:peexe AND "
    f"NOT tag:pedll AND "
    f"NOT tag:elf AND "
    f"NOT tag:html AND "
    f"NOT tag:javascript AND "
    f"NOT tag:android AND "
    f"NOT tag:msi AND "
    f"NOT tag:text AND "
    f"NOT tag:jar AND "
    f"NOT tag:java AND "
    f"NOT tag:mac AND "
    f"NOT tag:macho AND "
    f"(size:10mb-) AND "   # ✅ 20MB in bytes
    f"({fs_filter})"
)

print("[+] VT Query:")
print("   ", query)


# -----------------------------------------------------------
# VT SEARCH (API CALL CONTROL)
# -----------------------------------------------------------
SEARCH_URL = "https://www.virustotal.com/api/v3/intelligence/search"
headers = {"x-apikey": API_KEY}

params = {
    "query": query,
    "limit": 300
}

print("[+] Running VT search...")

all_items = []
cursor = None
api_calls = 0

while True:
    if cursor:
        params["cursor"] = cursor

    resp = requests.get(SEARCH_URL, headers=headers, params=params)

    if resp.status_code != 200:
        print(f"[-] HTTP ERROR: {resp.status_code}")
        print(resp.text)
        break

    data = resp.json()

    if "error" in data:
        print("[-] API ERROR:", data["error"])
        break

    chunk = data.get("data", [])
    print(f"    [+] Fetched: {len(chunk)} items")

    all_items.extend(chunk)

    api_calls += 1

    # ✅ STOP BASED ON API LIMIT (IMPORTANT)
    if api_calls >= MAX_API_CALLS:
        print(f"[!] Reached API call limit ({MAX_API_CALLS})")
        break

    cursor = data.get("meta", {}).get("cursor")
    if not cursor:
        break

    time.sleep(SLEEP_BETWEEN_CALLS)


print(f"[+] Total samples: {len(all_items)}")


if not all_items:
    print("[-] No results")
    exit()


# -----------------------------------------------------------
# EXTRACT DATA (FIXED TIMESTAMP)
# -----------------------------------------------------------
def ts_to_str(ts):
    try:
        if not ts or ts <= 0:
            return ""
        return datetime.datetime.fromtimestamp(
            int(ts), datetime.timezone.utc
        ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


rows = []

for item in all_items:
    attr = item.get("attributes", {})
    sha256 = item.get("id", "")

    names = attr.get("names", [])

    rows.append({
        "sha256": sha256,
        "primary_name": names[0] if names else "",
        "all_names": ", ".join(names[:10]),
        "file_type": attr.get("type_description", ""),
        "first_submission": ts_to_str(attr.get("first_submission_date")),
        "creation_date": ts_to_str(attr.get("creation_date")),
        "malicious_count": attr.get("last_analysis_stats", {}).get("malicious", 0),
    })


# -----------------------------------------------------------
# CREATE DATAFRAME
# -----------------------------------------------------------
df = pd.DataFrame(rows)


# -----------------------------------------------------------
# FILE TYPE SUMMARY
# -----------------------------------------------------------
summary_df = (
    df["file_type"]
    .value_counts()
    .reset_index()
)

summary_df.columns = ["file_type", "count"]

print("\n[+] File Type Summary:")
print(summary_df)


# -----------------------------------------------------------
# SAVE EXCEL
# -----------------------------------------------------------
output_folder = f"VT_SAMPLES_{today_str}"
os.makedirs(output_folder, exist_ok=True)

output_path = os.path.join(
    output_folder,
    f"VT_FILTERED_{yesterday_str}_TO_{today_str}.xlsx"
)

with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
    df.to_excel(writer, sheet_name="Raw_Data", index=False)
    summary_df.to_excel(writer, sheet_name="FileType_Summary", index=False)

print(f"[+] Saved → {output_path}")