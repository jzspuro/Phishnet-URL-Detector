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