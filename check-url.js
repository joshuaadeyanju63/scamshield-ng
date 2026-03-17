export default async function handler(req, res) {
  if (req.method !== "POST") {
    return res.status(405).json({ error: "Use POST request only" });
  }

  try {
    const { url } = req.body || {};

    if (!url || typeof url !== "string") {
      return res.status(400).json({ error: "Missing URL" });
    }

    const trimmedUrl = url.trim();

    if (!/^https?:\/\//i.test(trimmedUrl)) {
      return res.status(400).json({
        error: "URL must start with http:// or https://"
      });
    }

    const SAFE_BROWSING_KEY = process.env.SAFE_BROWSING_KEY;
    const URLSCAN_KEY = process.env.URLSCAN_KEY;

    const reasons = [];
    const lower = trimmedUrl.toLowerCase();

    const shorteners = ["bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd"];
    if (shorteners.some(short => lower.includes(short))) {
      reasons.push("URL shortener detected");
    }

    if (lower.startsWith("http://")) {
      reasons.push("Non-secure HTTP detected");
    }

    const riskyTlds = [".xyz", ".top", ".click", ".site", ".live", ".online", ".info", ".icu"];
    if (riskyTlds.some(tld => lower.includes(tld))) {
      reasons.push("Risky domain extension detected");
    }

    const digitCount = (lower.match(/\d/g) || []).length;
    if (digitCount >= 6) {
      reasons.push("Number-heavy URL detected");
    }

    let safeBrowsing = {
      checked: false,
      flagged: false,
      matches: []
    };

    if (SAFE_BROWSING_KEY) {
      const response = await fetch(
        `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${SAFE_BROWSING_KEY}`,
        {
          method: "POST",
          headers: {
            "Content-Type": "application/json"
          },
          body: JSON.stringify({
            client: {
              clientId: "scamshield-ng",
              clientVersion: "1.0.0"
            },
            threatInfo: {
              threatTypes: [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION"
              ],
              platformTypes: ["ANY_PLATFORM"],
              threatEntryTypes: ["URL"],
              threatEntries: [{ url: trimmedUrl }]
            }
          })
        }
      );

      const data = await response.json();

      safeBrowsing = {
        checked: true,
        flagged: Array.isArray(data.matches) && data.matches.length > 0,
        matches: data.matches || []
      };
    }

    let urlscan = {
      submitted: false,
      result: null,
      uuid: null
    };

    if (URLSCAN_KEY) {
      const response = await fetch("https://urlscan.io/api/v1/scan/", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "API-Key": URLSCAN_KEY
        },
        body: JSON.stringify({
          url: trimmedUrl,
          visibility: "unlisted"
        })
      });

      const data = await response.json();

      urlscan = {
        submitted: true,
        result: data.result || null,
        uuid: data.uuid || null
      };
    }

    let verdict = "unknown";
    if (safeBrowsing.checked) {
      verdict = safeBrowsing.flagged ? "unsafe" : "not_flagged";
    }

    return res.status(200).json({
      input: trimmedUrl,
      verdict,
      reasons,
      safeBrowsing,
      urlscan
    });

  } catch (error) {
    return res.status(500).json({
      error: "Server error",
      details: String(error)
    });
  }
}