import requests
import datetime
import pandas as pd
import time

API_KEY = ""  # <-- Add your VirusTotal Intelligence API key here


# -----------------------------------------------------------
# CONFIG
# -----------------------------------------------------------
MAX_API_CALLS = 10
RESULTS_PER_CALL = 300
SLEEP_BETWEEN_CALLS = 1


# -----------------------------------------------------------
# MANUAL DATE INPUT
# -----------------------------------------------------------
start_date = input("Enter START date (YYYY-MM-DD): ").strip()
end_date = input("Enter END date (YYYY-MM-DD): ").strip()

print(f"\n[+] Using UTC range: {start_date} → {end_date}")
print("[+] Running VT search...")

fs_filter = f"fs:{start_date}+ fs:{end_date}-"


# -----------------------------------------------------------
# BUILD QUERY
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
    f"(size:10mb-) AND "
    f"({fs_filter})"
)


# -----------------------------------------------------------
# VT SEARCH
# -----------------------------------------------------------
SEARCH_URL = "https://www.virustotal.com/api/v3/intelligence/search"
headers = {"x-apikey": API_KEY}

params = {
    "query": query,
    "limit": RESULTS_PER_CALL
}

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
    all_items.extend(chunk)
    api_calls += 1

    if api_calls >= MAX_API_CALLS:
        break

    cursor = data.get("meta", {}).get("cursor")
    if not cursor:
        break

    time.sleep(SLEEP_BETWEEN_CALLS)


print(f"\n[+] API Calls Used: {api_calls}")
print(f"[+] Total Samples Collected: {len(all_items)}")

if not all_items:
    print("[-] No results")
    exit()


# -----------------------------------------------------------
# TIMESTAMP CONVERSION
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


# -----------------------------------------------------------
# DETECTION HELPER
# -----------------------------------------------------------
def get_vendor_detection(analysis_results, vendor_name):
    return analysis_results.get(vendor_name, {}).get("result", "") or ""


# -----------------------------------------------------------
# EXTRACT DATA
# -----------------------------------------------------------
rows = []

for item in all_items:
    attr = item.get("attributes", {})
    sha256 = item.get("id", "")

    analysis_results = attr.get("last_analysis_results", {})
    names = attr.get("names", [])

    rows.append({
        "first_submission": ts_to_str(attr.get("first_submission_date")),
        "file_type": attr.get("type_description", ""),
        "file_name": names[0] if names else "",
        "sha256": sha256,
        "eset_nod32": get_vendor_detection(analysis_results, "ESET-NOD32"),
        "kaspersky": get_vendor_detection(analysis_results, "Kaspersky"),
        "microsoft": get_vendor_detection(analysis_results, "Microsoft"),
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


# -----------------------------------------------------------
# SAVE EXCEL IN CURRENT DIRECTORY
# -----------------------------------------------------------
output_path = f"VT_FILTERED_{start_date}_TO_{end_date}.xlsx"

with pd.ExcelWriter(output_path, engine="openpyxl") as writer:
    df.to_excel(writer, sheet_name="Raw_Data", index=False)
    summary_df.to_excel(writer, sheet_name="FileType_Summary", index=False)

print(f"[+] Excel Saved: {output_path}")