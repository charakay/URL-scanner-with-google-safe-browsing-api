const API_KEY = "YOUR_GOOGLE_API_KEY";

function checkSafeBrowsingBatch() {
  const sheet = SpreadsheetApp.getActiveSpreadsheet().getActiveSheet();
  const lastRow = sheet.getLastRow();

  const data = sheet.getRange(2, 5, lastRow - 1).getValues(); // Column E
  const results = [];
  const seen = new Set();

  // Prepare URL list
  const urls = data.map((row, i) => {
    let url = row[0];
    if (!url) return null;

    if (seen.has(url)) {
      results[i] = "Skipped (duplicate)";
      return null;
    }
    seen.add(url);

    if (!url.startsWith("http")) {
      url = "https://" + url;
    }

    return { url, index: i };
  }).filter(x => x !== null);

  // Batch size (Safe Browsing supports bulk)
  const BATCH_SIZE = 100;

  for (let i = 0; i < urls.length; i += BATCH_SIZE) {
    const batch = urls.slice(i, i + BATCH_SIZE);

    const payload = {
      client: {
        clientId: "choreo-soc",
        clientVersion: "1.0"
      },
      threatInfo: {
        threatTypes: ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
        platformTypes: ["ANY_PLATFORM"],
        threatEntryTypes: ["URL"],
        threatEntries: batch.map(item => ({ url: item.url }))
      }
    };

    try {
      const response = UrlFetchApp.fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${API_KEY}`,
        {
          method: "post",
          contentType: "application/json",
          payload: JSON.stringify(payload),
          muteHttpExceptions: true
        }
      );

      const res = JSON.parse(response.getContentText());

      // Default all as Clean
      batch.forEach(item => {
        results[item.index] = "Clean";
      });

      // If matches found
      if (res.matches) {
        res.matches.forEach(match => {
          const matchedUrl = match.threat.url;
          const threat = match.threatType;

          let verdict = "Suspicious";
          if (threat === "MALWARE") verdict = "Malicious";
          else if (threat === "SOCIAL_ENGINEERING") verdict = "Phishing";

          // Assign verdict to matching rows
          batch.forEach(item => {
            if (item.url === matchedUrl) {
              results[item.index] = verdict;
            }
          });
        });
      }

    } catch (e) {
      batch.forEach(item => {
        results[item.index] = "Error";
      });
    }
  }

  // Write results to Column F
  const output = results.map(r => [r || ""]);
  sheet.getRange(2, 6, output.length).setValues(output);
}
