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
const int MAX_HISTORY = 200;   // most saved scans we load at once
const int MAX_LEN = 100;   // longest string Levenshtein accepts

const string HISTORY_FILE = "phishnet_history.txt";
const string REPORT_FILE = "phishnet_latest_report.txt";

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
// ----------------------- MENU FUNCTIONS ------------------------

// Reads one menu choice. Anything that is not a single digit gives -1.
int readMenuChoice() {
    string line;
    cout << "Enter your choice: ";
    if (!getline(cin, line))
        return 5;                         // input closed: exit the program

    line = trimCopy(line);
    if (line.size() == 1 && isdigit(static_cast<unsigned char>(line[0])))
        return line[0] - '0';             // '3' - '0' = 3
    return -1;
}

void analyzeMenu(AnalysisResult& latest, bool& hasLatest) {
    string url;
    cout << "\nPaste a URL to analyze (it will NOT be opened): ";
    getline(cin, url);

    latest = analyzeUrl(url);
    hasLatest = true;
    displayResult(latest);

    if (saveAnalysis(latest))
        cout << "\nScan saved to " << HISTORY_FILE << '\n';
    else
        cout << "\nWarning: could not save the scan history.\n";
}

void historyMenu() {
    HistoryEntry history[MAX_HISTORY];
    int count = loadHistory(history, MAX_HISTORY);

    cout << "\n========== SCAN HISTORY ==========\n";
    if (count == 0) {
        cout << "No saved scans found.\n";
        return;
    }

    for (int i = 0; i < count; i++) {
        cout << i + 1 << ". " << history[i].url
             << " | Score: " << history[i].score
             << " | " << history[i].category << '\n';
    }
    cout << "Total saved scans: " << count << '\n';
}

void statisticsMenu() {
    HistoryEntry history[MAX_HISTORY];
    int count = loadHistory(history, MAX_HISTORY);

    int low = 0, medium = 0, high = 0, critical = 0, invalid = 0;
    int highest = 0;

    for (int i = 0; i < count; i++) {
        if (history[i].category == "LOW")
            low++;
        else if (history[i].category == "MEDIUM")
            medium++;
        else if (history[i].category == "HIGH")
            high++;
        else if (history[i].category == "CRITICAL")
            critical++;
        else
            invalid++;

        if (history[i].score > highest)
            highest = history[i].score;
    }

    cout << "\n========== SCAN STATISTICS ==========\n";
    cout << "Total scans       : " << count << '\n';
    cout << "Low risk          : " << low << '\n';
    cout << "Medium risk       : " << medium << '\n';
    cout << "High risk         : " << high << '\n';
    cout << "Critical risk     : " << critical << '\n';
    cout << "Invalid URLs      : " << invalid << '\n';
    cout << "Highest risk score: " << highest << " / 100\n";
}
// ----------------------- MENU FUNCTIONS ------------------------

// Reads one menu choice. Anything that is not a single digit gives -1.
int readMenuChoice() {
    string line;
    cout << "Enter your choice: ";
    if (!getline(cin, line))
        return 5;                         // input closed: exit the program

    line = trimCopy(line);
    if (line.size() == 1 && isdigit(static_cast<unsigned char>(line[0])))
        return line[0] - '0';             // '3' - '0' = 3
    return -1;
}

void analyzeMenu(AnalysisResult& latest, bool& hasLatest) {
    string url;
    cout << "\nPaste a URL to analyze (it will NOT be opened): ";
    getline(cin, url);

    latest = analyzeUrl(url);
    hasLatest = true;
    displayResult(latest);

    if (saveAnalysis(latest))
        cout << "\nScan saved to " << HISTORY_FILE << '\n';
    else
        cout << "\nWarning: could not save the scan history.\n";
}

void historyMenu() {
    HistoryEntry history[MAX_HISTORY];
    int count = loadHistory(history, MAX_HISTORY);

    cout << "\n========== SCAN HISTORY ==========\n";
    if (count == 0) {
        cout << "No saved scans found.\n";
        return;
    }

    for (int i = 0; i < count; i++) {
        cout << i + 1 << ". " << history[i].url
             << " | Score: " << history[i].score
             << " | " << history[i].category << '\n';
    }
    cout << "Total saved scans: " << count << '\n';
}

void statisticsMenu() {
    HistoryEntry history[MAX_HISTORY];
    int count = loadHistory(history, MAX_HISTORY);

    int low = 0, medium = 0, high = 0, critical = 0, invalid = 0;
    int highest = 0;

    for (int i = 0; i < count; i++) {
        if (history[i].category == "LOW")
            low++;
        else if (history[i].category == "MEDIUM")
            medium++;
        else if (history[i].category == "HIGH")
            high++;
        else if (history[i].category == "CRITICAL")
            critical++;
        else
            invalid++;

        if (history[i].score > highest)
            highest = history[i].score;
    }

    cout << "\n========== SCAN STATISTICS ==========\n";
    cout << "Total scans       : " << count << '\n';
    cout << "Low risk          : " << low << '\n';
    cout << "Medium risk       : " << medium << '\n';
    cout << "High risk         : " << high << '\n';
    cout << "Critical risk     : " << critical << '\n';
    cout << "Invalid URLs      : " << invalid << '\n';
    cout << "Highest risk score: " << highest << " / 100\n";
}

void exportMenu(const AnalysisResult& latest, bool hasLatest) {
    if (!hasLatest) {
        cout << "\nAnalyze a URL first; there is no report to export.\n";
        return;
    }

    if (exportReport(latest))
        cout << "\nReport exported successfully: " << REPORT_FILE << '\n';
    else
        cout << "\nCould not export the report.\n";
}
int main() {
    return 0;
}


// ----------------------- UTILITY FUNCTIONS ---------------------

string toLowerCopy(const string& value) {
    string result = value;
    for (size_t i = 0; i < result.size(); i++)
        result[i] = static_cast<char>(tolower(static_cast<unsigned char>(result[i])));
    return result;
}

string trimCopy(const string& value) {
    const string whitespace = " \t\n\r";
    size_t first = value.find_first_not_of(whitespace);
    if (first == string::npos)
        return "";
    size_t last = value.find_last_not_of(whitespace);
    return value.substr(first, last - first + 1);
}

bool endsWith(const string& text, const string& ending) {
    if (ending.size() > text.size())
        return false;
    return text.compare(text.size() - ending.size(), ending.size(), ending) == 0;
}

// POINTER: walks through the characters of a string one by one.
int countChar(const string& text, char target) {
    int count = 0;
    const char* p = text.c_str();     // p points to the first character
    while (*p != '\0') {              // '\0' marks the end of the text
        if (*p == target)
            count++;
        p++;                          // move the pointer to the next character
    }
    return count;
}

// Returns true if text contains any word from the array.
bool containsAny(const string& text, const string words[], int wordCount) {
    for (int i = 0; i < wordCount; i++)
        if (text.find(words[i]) != string::npos)
            return true;
    return false;
}

// ------------------------- URL PARSER -------------------------

UrlInfo parseUrl(const string& input) {
    UrlInfo info;
    info.originalUrl = trimCopy(input);
    info.normalizedUrl = info.originalUrl;

    if (info.originalUrl.empty()) {
        info.error = "The URL is empty.";
        return info;
    }

    for (size_t i = 0; i < info.originalUrl.size(); i++) {
        if (isspace(static_cast<unsigned char>(info.originalUrl[i]))) {
            info.error = "The URL contains whitespace.";
            return info;
        }
    }

    // If the user forgot the scheme, add https:// so we can parse it.
    string working = info.originalUrl;
    size_t schemeEnd = working.find("://");
    if (schemeEnd == string::npos) {
        working = "https://" + working;
        info.normalizedUrl = working;
        schemeEnd = working.find("://");
    }

    info.scheme = toLowerCopy(working.substr(0, schemeEnd));
    if (info.scheme != "http" && info.scheme != "https") {
        info.error = "Only HTTP and HTTPS URLs are supported.";
        return info;
    }

    // The "authority" is everything between :// and the first / ? or #
    size_t authorityStart = schemeEnd + 3;
    size_t authorityEnd = working.find_first_of("/?#", authorityStart);

    string authority;
    if (authorityEnd == string::npos)
        authority = working.substr(authorityStart);
    else
        authority = working.substr(authorityStart, authorityEnd - authorityStart);

    if (authority.empty()) {
        info.error = "No hostname was found.";
        return info;
    }

    // user@host: the real host comes AFTER the last '@'.
    size_t atPosition = authority.rfind('@');
    if (atPosition != string::npos) {
        info.hasAtSign = true;
        authority = authority.substr(atPosition + 1);
    }

    // Remove a port number (e.g. :8080) unless it is a [IPv6] address.
    if (authority[0] == '[') {
        size_t closing = authority.find(']');
        if (closing == string::npos) {
            info.error = "Malformed bracketed IP address.";
            return info;
        }
        info.host = authority.substr(0, closing + 1);
    }
    else {
        size_t colon = authority.rfind(':');
        if (colon != string::npos)
            authority = authority.substr(0, colon);
        info.host = authority;
    }

    info.host = toLowerCopy(info.host);
    while (!info.host.empty() && info.host[info.host.size() - 1] == '.')
        info.host.erase(info.host.size() - 1);

    if (info.host.empty() || info.host.find('.') == string::npos) {
        info.error = "The hostname is missing or incomplete.";
        return info;
    }

    // Path: from the first '/' up to '?' or '#'.
    if (authorityEnd != string::npos && working[authorityEnd] == '/') {
        size_t pathEnd = working.find_first_of("?#", authorityEnd);
        if (pathEnd == string::npos)
            info.path = working.substr(authorityEnd);
        else
            info.path = working.substr(authorityEnd, pathEnd - authorityEnd);
    }

    info.valid = true;
    return info;
}

// ----------------------- DOMAIN HELPERS -----------------------

bool looksLikeIPv4(const string& host) {
    int dots = 0;
    bool hasDigit = false;
    for (size_t i = 0; i < host.size(); i++) {
        if (host[i] == '.')
            dots++;
        else if (isdigit(static_cast<unsigned char>(host[i])))
            hasDigit = true;
        else
            return false;        // a letter means it is not an IP address
    }
    return dots == 3 && hasDigit;
}

// Gets the "main" part of a host:
//   login.paypal.com    -> paypal.com
//   mail.comsats.edu.pk -> comsats.edu.pk
string getMainDomain(const string& host) {
    int dots = countChar(host, '.');
    if (dots <= 1)
        return host;

    size_t last = host.rfind('.');                 // dot before the ending
    size_t second = host.rfind('.', last - 1);     // dot before the label
    if (second == string::npos || second == 0)
        return host;

    string middle = host.substr(second + 1, last - second - 1);
    bool twoLetterEnding = (host.size() - last - 1 == 2);
    bool genericMiddle = (middle == "com" || middle == "edu" || middle == "org" ||
        middle == "net" || middle == "gov" || middle == "co" ||
        middle == "ac");

    // Endings like .edu.pk or .co.uk need one more label.
    if (twoLetterEnding && genericMiddle) {
        size_t third = host.rfind('.', second - 1);
        if (third == string::npos)
            return host;
        return host.substr(third + 1);
    }
    return host.substr(second + 1);
}

// Attackers swap letters for look-alikes: paypa1.com, rnicrosoft.com.
// This undoes the tricks so we can compare with the real name.
string undoLookalikes(const string& text) {
    string result;
    for (size_t i = 0; i < text.size(); i++) {
        if (text[i] == '0')
            result += 'o';
        else if (text[i] == '1')
            result += 'l';
        else if (text[i] == '3')
            result += 'e';
        else if (text[i] == '5')
            result += 's';
        else if (text[i] == 'r' && i + 1 < text.size() && text[i + 1] == 'n') {
            result += 'm';        // "rn" looks like "m"
            i++;                  // skip the 'n' as well
        }
        else
            result += text[i];
    }
    return result;
}

// "paypal.com" -> "paypal"
string brandOf(const string& trustedDomain) {
    return trustedDomain.substr(0, trustedDomain.find('.'));
}



// ------------------ LEVENSHTEIN (EDIT DISTANCE) ---------------

int smallestOfThree(int a, int b, int c) {
    int smallest = a;
    if (b < smallest) smallest = b;
    if (c < smallest) smallest = c;
    return smallest;
}

// Minimum number of single-letter edits (add, remove, change)
// needed to turn one string into the other.
// "goggle.com" -> "google.com" is 1 edit.
int levenshteinDistance(const string& first, const string& second) {
    int rows = static_cast<int>(first.size()) + 1;
    int cols = static_cast<int>(second.size()) + 1;

    if (rows > MAX_LEN || cols > MAX_LEN)
        return 999;                          // too long to compare

    int table[MAX_LEN][MAX_LEN];             // 2D ARRAY

    for (int i = 0; i < rows; i++)
        table[i][0] = i;
    for (int j = 0; j < cols; j++)
        table[0][j] = j;

    for (int i = 1; i < rows; i++) {
        for (int j = 1; j < cols; j++) {
            int cost = (first[i - 1] == second[j - 1]) ? 0 : 1;
            table[i][j] = smallestOfThree(table[i - 1][j] + 1,        // remove
                table[i][j - 1] + 1,        // add
                table[i - 1][j - 1] + cost); // change
        }
    }
    return table[rows - 1][cols - 1];
}



// ------------------------ RISK ENGINE -------------------------

// POINTER PARAMETER: result points at the caller's AnalysisResult,
// so this function changes the real one (no copy is made).
void addWarning(AnalysisResult* result, const string& message, int points) {
    if (result->warningCount < MAX_WARNINGS) {
        result->warnings[result->warningCount].message = message;
        result->warnings[result->warningCount].points = points;
        result->warningCount++;
    }
    result->riskScore += points;
}

string categoryForScore(int score) {
    if (score < 25)
        return "LOW";
    else if (score < 50)
        return "MEDIUM";
    else if (score < 75)
        return "HIGH";
    else
        return "CRITICAL";
}

AnalysisResult analyzeUrl(const string& input) {
    AnalysisResult result;
    result.submittedUrl = trimCopy(input);

    UrlInfo info = parseUrl(input);
    result.validUrl = info.valid;
    result.host = info.host;

    // Step 1: if the URL cannot be understood, stop here.
    if (!info.valid) {
        result.riskCategory = "INVALID";
        addWarning(&result, "URL parsing failed: " + info.error, 0);
        return result;
    }

    result.mainDomain = getMainDomain(info.host);
    string fullUrl = toLowerCopy(info.normalizedUrl);
    bool isIp = looksLikeIPv4(info.host) || info.host[0] == '[';

    // Step 2: is the main domain on the trusted list?
    // POINTER: p moves through the TRUSTED_DOMAINS array.
    for (const string* p = TRUSTED_DOMAINS; p < TRUSTED_DOMAINS + TRUSTED_COUNT; p++) {
        if (result.mainDomain == *p) {
            result.trustedDomain = true;
            break;
        }
    }

    // Step 3: structure rules (each one adds points).
    if (info.hasAtSign)
        addWarning(&result, "The URL contains '@', which can hide the real host.", 20);

    if (isIp)
        addWarning(&result, "The URL uses an IP address instead of a domain name.", 20);

    if (info.scheme != "https")
        addWarning(&result, "The URL does not use HTTPS.", 10);

    if (info.normalizedUrl.size() > 100)
        addWarning(&result, "The URL is unusually long (over 100 characters).", 10);

    if (countChar(info.host, '.') >= 4)
        addWarning(&result, "The hostname has many dot-separated levels.", 15);

    if (containsAny(fullUrl, SUSPICIOUS_WORDS, WORD_COUNT))
        addWarning(&result, "The URL contains a word often used in account scams.", 10);

    if (info.host.find("xn--") != string::npos)
        addWarning(&result, "The hostname contains a punycode (xn--) label.", 15);

    if (countChar(info.host, '-') >= 2)
        addWarning(&result, "The hostname contains several hyphens.", 10);
    else if (countChar(info.host, '-') == 1)
        addWarning(&result, "The hostname contains a hyphen; inspect it carefully.", 5);

    for (int i = 0; i < ENDING_COUNT; i++) {
        if (endsWith(info.host, RISKY_ENDINGS[i])) {
            addWarning(&result, "The domain ends with " + RISKY_ENDINGS[i] +
                ", often used for throw-away sites.", 10);
            break;
        }
    }

    // Step 4: imitation rules.
    if (result.trustedDomain) {
        // A real trusted domain lowers the risk a little.
        addWarning(&result, "The main domain (" + result.mainDomain +
            ") is on the trusted list.", -15);
    }
    else if (!isIp) {
        string fixedDomain = undoLookalikes(result.mainDomain);
        bool found = false;

        // 4a. Look-alike letters or small typos.
        for (int i = 0; i < TRUSTED_COUNT && !found; i++) {
            int fixedDistance = levenshteinDistance(fixedDomain, TRUSTED_DOMAINS[i]);
            int rawDistance = levenshteinDistance(result.mainDomain, TRUSTED_DOMAINS[i]);

            if (fixedDistance == 0) {
                addWarning(&result, "Look-alike characters imitate " +
                    TRUSTED_DOMAINS[i] + " (0 for o, 1 for l, rn for m).", 45);
                result.imitatedDomain = TRUSTED_DOMAINS[i];
                found = true;
            }
            else if (rawDistance <= 2 && result.mainDomain.size() >= 8) {
                addWarning(&result, "The domain is almost identical to " +
                    TRUSTED_DOMAINS[i] + " (typo-squatting).", 35);
                result.imitatedDomain = TRUSTED_DOMAINS[i];
                found = true;
            }
        }

        // 4b. A brand name hidden in the host: paypal.com.evil-site.top
        string fixedHost = undoLookalikes(info.host);
        for (int i = 0; i < TRUSTED_COUNT && !found; i++) {
            string brand = brandOf(TRUSTED_DOMAINS[i]);
            if (brand.size() >= 5 && fixedHost.find(brand) != string::npos) {
                addWarning(&result, "The brand name '" + brand +
                    "' appears in a domain that does not belong to it.", 30);
                result.imitatedDomain = TRUSTED_DOMAINS[i];
                found = true;
            }
        }
    }

    // Step 5: keep the score between 0 and 100, then pick a category.
    if (result.riskScore > 100)
        result.riskScore = 100;
    if (result.riskScore < 0)
        result.riskScore = 0;

    result.riskCategory = categoryForScore(result.riskScore);
    return result;
}


// ---------------------- DISPLAY FUNCTIONS ----------------------

// Prints the warnings. POINTER: w starts at the first warning
// and moves forward with w++.
void printWarnings(ostream& out, const AnalysisResult& result) {
    if (result.warningCount == 0) {
        out << "- No warning rules were triggered.\n";
        return;
    }

    const WarningItem* w = result.warnings;
    for (int i = 0; i < result.warningCount; i++, w++) {
        out << "- " << w->message << " (";
        if (w->points >= 0)
            out << "+";
        out << w->points << " points)\n";
    }
}

void displayResult(const AnalysisResult& result) {
    cout << "\n========== PHISHNET / URL ANALYSIS ==========\n";
    cout << "Submitted URL : " << result.submittedUrl << '\n';
    cout << "Extracted host: " << (result.host.empty() ? "N/A" : result.host) << '\n';
    if (!result.mainDomain.empty())
        cout << "Main domain   : " << result.mainDomain << '\n';
    cout << "URL parsed    : " << (result.validUrl ? "Yes" : "No") << '\n';
    cout << "Trusted domain: " << (result.trustedDomain ? "Yes" : "No") << '\n';
    if (!result.imitatedDomain.empty())
        cout << "Imitates      : " << result.imitatedDomain << '\n';
    cout << "Risk score    : " << result.riskScore << " / 100\n";
    cout << "Risk category : " << result.riskCategory << '\n';

    cout << "\nDetected indicators:\n";
    printWarnings(cout, result);

    cout << "\nReminder: a low score is not proof that a website is safe.\n";
}

// ----------------------- FILE HANDLING -------------------------

// Adds one scan to the end of the history file.
// Each line looks like:  url|host|score|category
bool saveAnalysis(const AnalysisResult& result) {
    ofstream out(HISTORY_FILE, ios::app);     // ios::app = add to the end
    if (!out)
        return false;

    string safeUrl = result.submittedUrl;
    for (size_t i = 0; i < safeUrl.size(); i++)
        if (safeUrl[i] == '|')                // '|' is our separator
            safeUrl[i] = '/';

    out << safeUrl << '|' << result.host << '|'
        << result.riskScore << '|' << result.riskCategory << '\n';
    return true;
}

// Splits one history line into a HistoryEntry. POINTER: entry points at
// the array slot that must be filled.
bool parseHistoryLine(const string& line, HistoryEntry* entry) {
    size_t bar1 = line.find('|');
    if (bar1 == string::npos) return false;
    size_t bar2 = line.find('|', bar1 + 1);
    if (bar2 == string::npos) return false;
    size_t bar3 = line.find('|', bar2 + 1);
    if (bar3 == string::npos) return false;

    entry->url = line.substr(0, bar1);
    entry->host = line.substr(bar1 + 1, bar2 - bar1 - 1);
    entry->score = atoi(line.substr(bar2 + 1, bar3 - bar2 - 1).c_str());
    entry->category = line.substr(bar3 + 1);
    return true;
}

// Reads the history file into the array and returns how many were read.
int loadHistory(HistoryEntry history[], int maxEntries) {
    ifstream in(HISTORY_FILE);
    if (!in)
        return 0;

    int count = 0;
    string line;
    while (count < maxEntries && getline(in, line)) {
        if (parseHistoryLine(line, &history[count]))
            count++;
    }
    return count;
}

bool exportReport(const AnalysisResult& result) {
    ofstream out(REPORT_FILE);
    if (!out)
        return false;

    out << "========== PHISHNET INVESTIGATION REPORT ==========\n";
    out << "Submitted URL : " << result.submittedUrl << '\n';
    out << "Extracted host: " << (result.host.empty() ? "N/A" : result.host) << '\n';
    out << "Main domain   : " << (result.mainDomain.empty() ? "N/A" : result.mainDomain) << '\n';
    out << "URL parsed    : " << (result.validUrl ? "Yes" : "No") << '\n';
    out << "Trusted domain: " << (result.trustedDomain ? "Yes" : "No") << '\n';
    if (!result.imitatedDomain.empty())
        out << "Imitates      : " << result.imitatedDomain << '\n';
    out << "Risk score    : " << result.riskScore << " / 100\n";
    out << "Risk category : " << result.riskCategory << "\n\n";

    out << "Detected indicators:\n";
    printWarnings(out, result);

    out << "\nDISCLAIMER: PhishNet is an educational, offline, rule-based "
        << "screening tool. It does not visit submitted URLs, verify website "
        << "ownership, or guarantee that a URL is safe or malicious.\n";
    return true;
}


