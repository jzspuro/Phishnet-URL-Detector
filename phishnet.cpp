// ============================================================
// PHISHNET
// Intelligent Phishing URL Detection & Risk Analysis System
// Course : Computer Programming (1st Semester UG)
// Standard: C++17
//
// How it works (big picture):
//   1. The user types a URL (it is never opened).
//   2. parseUrl() splits it into scheme, host and path.
//   3. analyzeUrl() checks the URL against a list of warning rules.
//      Every rule that fires adds points to the risk score.
//   4. The score (0-100) is turned into LOW / MEDIUM / HIGH / CRITICAL.
//   5. Results are shown on screen and saved to a history file.
//
// Concepts used: structures, arrays, pointers, loops, functions,
//                conditionals, and file handling.
// ============================================================

#include <iostream>
#include <string>
#include <fstream>
#include <cctype>
#include <cstdlib>

using namespace std;

// ------------------------- CONSTANTS --------------------------

const int MAX_WARNINGS = 15;    // most warnings one URL can trigger
const int MAX_HISTORY  = 200;   // most saved scans we load at once
const int MAX_LEN      = 100;   // longest string Levenshtein accepts

const string HISTORY_FILE = "phishnet_history.txt";
const string REPORT_FILE  = "phishnet_latest_report.txt";

// ARRAY: well-known sites that attackers like to imitate.
const string TRUSTED_DOMAINS[] = {
    "google.com", "youtube.com", "microsoft.com", "apple.com",
    "paypal.com", "amazon.com", "facebook.com", "instagram.com",
    "wikipedia.org", "github.com", "comsats.edu.pk"
};
const int TRUSTED_COUNT = sizeof(TRUSTED_DOMAINS) / sizeof(TRUSTED_DOMAINS[0]);

// ARRAY: words often used in "verify your account" scams.
const string SUSPICIOUS_WORDS[] = {
    "login", "verify", "update", "secure", "account",
    "password", "signin", "confirm", "wallet", "banking"
};
const int WORD_COUNT = sizeof(SUSPICIOUS_WORDS) / sizeof(SUSPICIOUS_WORDS[0]);

// ARRAY: domain endings that are often abused for throw-away sites.
const string RISKY_ENDINGS[] = {
    ".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".zip"
};
const int ENDING_COUNT = sizeof(RISKY_ENDINGS) / sizeof(RISKY_ENDINGS[0]);

// ------------------------- STRUCTURES -------------------------

// The pieces of a URL after parsing.
struct UrlInfo {
    string originalUrl;
    string normalizedUrl;   // original, with https:// added if missing
    string scheme;          // http or https
    string host;            // e.g. login.paypal.com
    string path;
    bool   hasAtSign = false;
    bool   valid = false;
    string error;
};

// One triggered rule: what we found and how many points it added.
struct WarningItem {
    string message;
    int    points = 0;
};

// Everything we learn about one URL.
struct AnalysisResult {
    string submittedUrl;
    string host;
    string mainDomain;              // e.g. paypal.com
    bool   validUrl = false;
    bool   trustedDomain = false;   // main domain is in TRUSTED_DOMAINS
    string imitatedDomain;          // trusted site being copied, if any
    int    riskScore = 0;
    string riskCategory;
    WarningItem warnings[MAX_WARNINGS];   // ARRAY of structures
    int    warningCount = 0;
};

// One saved line of the history file.
struct HistoryEntry {
    string url;
    string host;
    int    score = 0;
    string category;
};

int main() {
    return 0;
}