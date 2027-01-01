// Rules engine for Roman Urdu / Urdu / English scam messages.
//
// Everything here runs offline: no key, no network. Each signal adds
// weight and a plain Roman Urdu reason, so the verdict can always be
// explained to the person who received the message. An optional AI
// second opinion can sit on top of this later; the rules verdict is
// the one that must stand on its own.

const OFFICIAL_DOMAINS = [
  "jazzcash.com.pk",
  "easypaisa.com.pk",
  "hbl.com",
  "meezanbank.com",
  "ubldigital.com",
  "mcb.com.pk",
  "abl.com",
  "bankalfalah.com",
  "bankislami.com.pk",
  "faysalbank.com",
  "soneri.com.pk",
  "nbp.com.pk",
  "bop.com.pk",
  "sadapay.pk",
  "nayapay.com",
  "nadra.gov.pk",
  "bisp.gov.pk",
  "gov.pk",
];

// Brand names scammers copy. A domain that contains one of these but is
// not the real domain is a look-alike.
const BRANDS = [
  "jazzcash",
  "easypaisa",
  "hbl",
  "meezan",
  "ubl",
  "mcb",
  "alliedbank",
  "bankalfalah",
  "bankislami",
  "faysalbank",
  "soneri",
  "nationalbank",
  "sadapay",
  "nayapay",
  "nadra",
  "bisp",
  "ehsaas",
  "benazir",
];

const SHORTENERS = [
  "bit.ly",
  "tinyurl.com",
  "t.co",
  "goo.gl",
  "rb.gy",
  "cutt.ly",
  "shorturl.at",
  "is.gd",
  "rebrand.ly",
];

const RISKY_TLDS = [".xyz", ".top", ".click", ".buzz", ".online", ".site", ".fun", ".icu", ".vip", ".loan"];

const LINK_WORDS = [
  "verify",
  "login",
  "secure",
  "update",
  "confirm",
  "account",
  "free",
  "prize",
  "bonus",
  "claim",
  "reward",
  "wallet",
  "otp",
];

function normalize(text) {
  return String(text || "")
    .toLowerCase()
    .replace(/[‘’]/g, "'")
    .replace(/\s+/g, " ")
    .trim();
}

// Scammers write "jazzc4sh" or "easy-paisa" to dodge simple filters.
// Squash separators and common digit swaps before brand matching.
function squash(value) {
  return String(value || "")
    .toLowerCase()
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/[^a-z]/g, "");
}

export function extractLinks(text) {
  const raw = String(text || "");
  const matches = raw.match(
    /\b(?:https?:\/\/|www\.)[^\s<>"')\]]+|\b[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:\/[^\s<>"')\]]*)?/gi
  );
  if (!matches) return [];
  const seen = new Set();
  const links = [];
  for (const match of matches) {
    // A bare "rs.500" style amount or a version number is not a link.
    if (!/[a-z]/i.test(match)) continue;
    const cleaned = match.replace(/[.,;:!?]+$/, "");
    if (!cleaned.includes(".")) continue;
    // "Rs.5000" is an amount, not a domain: a bare link must end in a
    // letter TLD (or carry an explicit scheme / www prefix).
    const hostPart = cleaned.replace(/^https?:\/\//i, "").split("/")[0];
    const lastLabel = hostPart.split(".").pop();
    const isIp = /^\d{1,3}(\.\d{1,3}){3}$/.test(hostPart);
    if (!isIp && !/^[a-z]{2,}$/i.test(lastLabel)) continue;
    const key = cleaned.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    links.push(cleaned);
  }
  return links.slice(0, 10);
}

function parseHost(link) {
  let value = link.trim();
  if (!/^https?:\/\//i.test(value)) value = `http://${value}`;
  try {
    const url = new URL(value);
    return { url, host: url.hostname.toLowerCase() };
  } catch {
    return { url: null, host: "" };
  }
}

function isOfficialHost(host) {
  return OFFICIAL_DOMAINS.some(
    (domain) => host === domain || host.endsWith(`.${domain}`)
  );
}

export function analyzeLink(link) {
  const { url, host } = parseHost(link);
  const signals = [];
  let score = 0;
  const add = (code, title, detail, weight) => {
    signals.push({ code, title, detail, weight });
    score += weight;
  };

  if (!host) {
    add("link-unreadable", "Link parha nahi ja saka", "Ye link aam websites jaisa nahi lagta, is par click na karein.", 25);
    return { link, host, official: false, score: Math.min(score, 100), signals };
  }

  const official = isOfficialHost(host);
  const squashedHost = squash(host);
  const brandHit = BRANDS.find((brand) => squashedHost.includes(brand));

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
    add("link-ip-host", "Link mein naam ki jagah number hai", "Asli bank ya wallet company apne naam wala address use karti hai, sirf numbers wala nahi.", 35);
  }
  if (host.startsWith("xn--") || host.includes(".xn--")) {
    add("link-punycode", "Link mein chhupa hua naam hai", "Ye link asal naam chhupa kar kisi aur website par le ja sakta hai.", 30);
  }
  if (SHORTENERS.some((s) => host === s || host.endsWith(`.${s}`))) {
    add("link-shortener", "Chhota kiya gaya link hai", "Short link asal website ko chhupa deta hai. Bank ya wallet ke kaam ke liye aisa link nahi bheja jata.", 25);
  }
  if (brandHit && !official) {
    add("link-lookalike-brand", "Jaali naam wala link lagta hai", `Link mein "${brandHit}" ka naam hai lekin ye unki asal website nahi hai. Naam milta julta rakh kar dhoka diya jata hai.`, 45);
  }
  if (!official && RISKY_TLDS.some((tld) => host.endsWith(tld))) {
    add("link-risky-tld", "Link ka aakhri hissa mashkook hai", "Is qisam ke saste web address aksar jaali websites ke liye use hote hain.", 15);
  }
  const hostWords = host.split(/[.-]/);
  const baitWords = LINK_WORDS.filter((word) => hostWords.includes(word));
  if (!official && baitWords.length >= 2) {
    add("link-bait-words", "Link mein lalach walay alfaaz hain", "Verify, free, prize jaisay alfaaz link mein daal kar click karwaya jata hai.", 15);
  }
  if (url && url.protocol === "http:" && /^https?:\/\//i.test(link)) {
    add("link-not-https", "Link mehfooz (https) nahi hai", "Paisay ya account walay kaam ke liye hamesha https wali asal website use hoti hai.", 10);
  }
  if (url && (url.username || url.password)) {
    add("link-at-trick", "Link mein @ wala dhoka hai", "@ se pehle wala hissa asal website nahi hota, asal website @ ke baad hoti hai.", 35);
  }
  if (host.split(".").length >= 5 && !official) {
    add("link-many-subdomains", "Link bohot lamba aur uljha hua hai", "Asal naam chhupanay ke liye link ko lamba kiya gaya lagta hai.", 10);
  }

  return { link, host, official, score: Math.min(score, 100), signals };
}

// Message-level signals. Patterns cover Roman Urdu, Urdu script and
// English spellings people actually receive.
const MESSAGE_SIGNALS = [
  {
    code: "asks-otp",
    category: "otp-theft",
    weight: 45,
    pattern: /\b(otp|one time password|verification code|pin code|atm pin)\b|او ٹی پی|پن کوڈ/i,
    title: "OTP ya PIN manga ja raha hai",
    detail: "Bank, JazzCash ya EasyPaisa kabhi OTP ya PIN nahi mangtay. Jo mangay, wohi chor hai.",
  },
  {
    code: "asks-password",
    category: "otp-theft",
    weight: 40,
    pattern: /\b(password|passcode)\b[^.]{0,40}\b(bhej|send|share|bata|likh|enter)\b|\b(bhej|send|share|bata)\w*\b[^.]{0,40}\b(password|passcode)\b/i,
    title: "Password manga ja raha hai",
    detail: "Apna password kisi ko na dein, chahe woh bank ka banda hi kyun na lagay.",
  },
  {
    code: "account-threat",
    category: "fake-bank-alert",
    weight: 30,
    pattern: /(account|acount|khata|sim|wallet|card)[^.]{0,50}(band|block|freeze|suspend|close|khatam ho jaye|band ho jaye)|بند ہو جائے|بلاک/i,
    title: "Account band honay ki dhamki hai",
    detail: "Dhamki de kar ghabrahat paida karna scam ki sab se aam chaal hai.",
  },
  {
    code: "urgency",
    category: "fake-bank-alert",
    weight: 18,
    pattern: /\b(foran|fauran|jaldi|abhi|aaj hi|last chance|aakhri moqa|akhri moqa|24 ghant|24 hour|within \d+ (hour|minute)|urgent|immediately|expire ho jaye ga|khatam ho jaye ga)\b|فوراً|جلدی/i,
    title: "Jaldi ka pressure dala ja raha hai",
    detail: "Scammer chahta hai aap sochein baghair click ya payment kar dein.",
  },
  {
    code: "prize",
    category: "prize-scam",
    weight: 32,
    pattern: /(mubarak|congratulations|you (have )?won|jeet (gaye|liya|chuke)|inam|inaam|prize|lottery|lucky draw|qurra|qura andazi)[^.]{0,80}|انعما|انعام|قرعہ/i,
    title: "Prize ya inam jeetnay ka dawa hai",
    detail: "Jo muqablay mein hissa hi nahi liya, us ka prize nahi milta. Ye lalach wala jaal hai.",
  },
  {
    code: "pay-first-fee",
    category: "prize-scam",
    weight: 30,
    pattern: /(pehle|pahle|advance|processing fee|delivery fee|tax|charges?)[^.]{0,60}(bhej|jama|pay|ada|transfer|rs\.?|rupee|rupay)|(?:rs\.?|rupee|rupay)\s*[\d,]+[^.]{0,50}(bhej|jama|transfer|fee)/i,
    title: "Pehle paisay bhejnay ko kaha ja raha hai",
    detail: "Asal prize ya sarkari madad ke liye pehle paisay kabhi nahi mange jatay.",
  },
  {
    code: "send-money",
    category: "impersonation",
    weight: 24,
    pattern: /\b(paisay|pese|raqam|amount)\b[^.]{0,40}\b(bhej|transfer|jama|send)\w*\b|\b(bhej|transfer)\w*\b[^.]{0,40}\b(paisay|raqam|amount|jazzcash|easypaisa)\b|پیسے بھیج/i,
    title: "Paisay bhejnay ko kaha ja raha hai",
    detail: "Paisay bhejnay se pehle ruk kar ghar walon ya asal number par call kar ke tasdeeq karein.",
  },
  {
    code: "impersonates-authority",
    category: "impersonation",
    weight: 26,
    pattern: /\b(fia|police|army|isi|court|adalat|judge|customs|nadra|benazir|bisp|ehsaas program|state bank|sbp)\b[^.]{0,60}\b(call|bol raha|se baat|officer|afsar|notice|case|girftar|arrest)\b|\b(officer|afsar)\b[^.]{0,40}\b(fia|police|bank|nadra)\b/i,
    title: "Sarkari idaray ya officer ban kar baat ki ja rahi hai",
    detail: "Asal officer phone par paisay ya OTP nahi mangta. Call kaat kar khud asal number par call karein.",
  },
  {
    code: "bank-impersonation",
    category: "fake-bank-alert",
    weight: 20,
    pattern: /\b(bank|jazzcash|easypaisa|wallet) (se|ki taraf se|helpline|officer|numainda)\b|\b(helpline|customer care) se (bol|baat)\b/i,
    title: "Bank ya wallet company ban kar rabta kiya gaya hai",
    detail: "Naam sun kar bharosa na karein, number kisi ka bhi ho sakta hai.",
  },
  {
    code: "verify-link-push",
    category: "wallet-phishing",
    weight: 24,
    pattern: /(link par|link pe|neechay diye|neeche diye|click kar|click karein|tap kar)[^.]{0,60}(verify|tasdeeq|update|login|confirm|maloomat|details?)|(verify|tasdeeq|update) (karein|karain|kijiye)[^.]{0,40}link/i,
    title: "Link par click kar ke maloomat denay ko kaha ja raha hai",
    detail: "Account ki maloomat hamesha asal app ya asal website par dein, message walay link par nahi.",
  },
  {
    code: "biometric-sim",
    category: "fake-bank-alert",
    weight: 24,
    pattern: /(sim|biometric|angootha|fingerprint)[^.]{0,60}(verify|tasdeeq|band|block|update)|تصدیق/i,
    title: "SIM ya biometric verification ka bahana hai",
    detail: "SIM ki tasdeeq sirf company ki dukaan ya asal app se hoti hai, link se nahi.",
  },
  {
    code: "asks-cnic",
    category: "impersonation",
    weight: 22,
    pattern: /\b(cnic|shanakhti card|id card number)\b[^.]{0,50}\b(bhej|send|share|bata|tasveer|photo|number)\b|\b(bhej|send|share)\w*\b[^.]{0,40}\b(cnic|shanakhti card)\b/i,
    title: "CNIC ki maloomat mangi ja rahi hai",
    detail: "CNIC number aur tasveer se aap ke naam par account ya SIM khul sakti hai.",
  },
  {
    code: "job-investment",
    category: "job-investment",
    weight: 28,
    pattern: /(ghar baithe|ghar bethay|part time job|online earning|rozana|daily)[^.]{0,60}(rs\.?|rupee|rupay|kamai|earning|profit)|(?:double|dugna|2x)[^.]{0,40}(paisay|raqam|profit|munafa)|guaranteed (profit|munafa|income)|سرمایہ کاری/i,
    title: "Asaan kamai ya dugnay munafay ka lalach hai",
    detail: "Bina mehnat pakki kamai ka wada aksar paisay doobnay par khatam hota hai.",
  },
  {
    code: "parcel-fee",
    category: "parcel-fee",
    weight: 26,
    pattern: /(parcel|package|courier|gift|tohfa)[^.]{0,70}(customs|fee|charges?|ruk gaya|held|delivery ke liye)|کسٹم/i,
    title: "Parcel chhuranay ke liye fee mangi ja rahi hai",
    detail: "Anjaan parcel ki fee phone par mangna aam scam hai, pehle courier company se khud poochhein.",
  },
  {
    code: "gov-aid-promise",
    category: "impersonation",
    weight: 26,
    pattern: /\b(benazir|bisp|ehsaas|wazifa|imdad|raashan|rashan)\b[^.]{0,70}\b(milenge|milay ga|mile ga|approved|manzoor|rs\.?|rupee|rupay|raqam)\b/i,
    title: "Sarkari imdad ke naam par raqam ka wada hai",
    detail: "BISP ya Ehsaas ki raqam kabhi phone par fee de kar nahi milti, ye naam istemal kar ke dhoka diya jata hai.",
  },
  {
    code: "keep-secret",
    category: "impersonation",
    weight: 20,
    pattern: /(kisi ko (mat|na) bata|ghar walon ko na bata|secret rakh|chup chaap|dont tell|do not tell)/i,
    title: "Baat chhupanay ko kaha ja raha hai",
    detail: "Scammer nahi chahta ke ghar walay aap ko rok dein. Aisi baat foran ghar walon ko batayein.",
  },
];

const CATEGORY_LABELS = {
  "otp-theft": "OTP / PIN chori",
  "fake-bank-alert": "Jaali bank alert",
  "wallet-phishing": "Jaali wallet link",
  "prize-scam": "Prize scam",
  impersonation: "Kisi aur ki pehchan ka dhoka",
  "job-investment": "Job / investment scam",
  "parcel-fee": "Parcel fee scam",
  safe: "Koi khaas khatra nahi mila",
  unknown: "Mashkook message",
};

export function categoryLabel(category) {
  return CATEGORY_LABELS[category] || CATEGORY_LABELS.unknown;
}

function safeActions(verdict, category) {
  if (verdict === "safe") {
    return [
      "Phir bhi kisi link par apni maloomat na dein, asal app hi use karein.",
      "Shak barqarar ho to bank ya company ke asal number par khud call karein.",
    ];
  }
  const actions = [
    "Is message ke link par click na karein aur koi maloomat na dein.",
    "OTP, PIN ya password kisi ko na batayein, chahe woh jo bhi kahay.",
    "Ghar ke guardian ya kisi baray ko ye message dikhayein.",
  ];
  if (category === "otp-theft" || category === "fake-bank-alert" || category === "wallet-phishing") {
    actions.push("Agar maloomat de di hain to foran bank / wallet helpline par call kar ke account band karwayein.");
  }
  if (verdict === "dangerous") {
    actions.push("Number block kar dein aur message ka screenshot sambhal kar rakhein.");
  }
  return actions;
}

export function analyzeMessage(text, inputType = "message") {
  const normalized = normalize(text);
  const links = extractLinks(text).map(analyzeLink);
  const reasons = [];
  const categoryWeights = new Map();
  let score = 0;

  const addReason = (signal) => {
    reasons.push({
      code: signal.code,
      title: signal.title,
      detail: signal.detail,
      weight: signal.weight,
    });
    score += signal.weight;
    if (signal.category) {
      categoryWeights.set(
        signal.category,
        (categoryWeights.get(signal.category) || 0) + signal.weight
      );
    }
  };

  for (const signal of MESSAGE_SIGNALS) {
    if (signal.pattern.test(normalized) || signal.pattern.test(String(text || ""))) {
      addReason(signal);
    }
  }

  // Link risk counts once at its strongest, so pasting the same bad
  // link twice does not inflate the score.
  const worstLink = links.reduce(
    (worst, link) => (link.score > (worst?.score || 0) ? link : worst),
    null
  );
  if (worstLink && worstLink.score > 0) {
    for (const signal of worstLink.signals) {
      reasons.push(signal);
    }
    score += worstLink.score;
    const linkCategory = worstLink.signals.some((s) => s.code === "link-lookalike-brand")
      ? "wallet-phishing"
      : "unknown";
    if (linkCategory !== "unknown") {
      categoryWeights.set(
        linkCategory,
        (categoryWeights.get(linkCategory) || 0) + worstLink.score
      );
    }
  } else if (links.length > 0 && links.every((link) => link.official)) {
    reasons.push({
      code: "official-link",
      title: "Link asal website ka lagta hai",
      detail: "Link ka address asal company walay address se milta hai, phir bhi maloomat soch kar dein.",
      weight: 0,
    });
  }

  if (inputType === "link" && links.length === 0) {
    reasons.push({
      code: "no-link-found",
      title: "Koi link nahi mila",
      detail: "Jo text diya gaya hai us mein koi web link nazar nahi aya.",
      weight: 0,
    });
  }

  score = Math.min(100, Math.round(score));
  const verdict = score >= 65 ? "dangerous" : score >= 30 ? "suspicious" : "safe";

  let category = "safe";
  if (verdict !== "safe" || categoryWeights.size > 0) {
    category =
      [...categoryWeights.entries()].sort((a, b) => b[1] - a[1])[0]?.[0] ||
      "unknown";
    if (verdict === "safe" && score < 15) category = "safe";
  }

  reasons.sort((a, b) => b.weight - a.weight);

  return {
    riskScore: score,
    verdict,
    category,
    categoryLabel: categoryLabel(category),
    reasons,
    links: links.map(({ link, host, official, score: linkScore, signals }) => ({
      link,
      host,
      official,
      score: linkScore,
      signals: signals.map((s) => s.code),
    })),
    safeActions: safeActions(verdict, category),
    engine: "rules",
  };
}

export function validateCheckInput({ text, inputType } = {}) {
  const value = String(text || "").trim();
  if (!value) return "Pehle woh message ya link paste karein jo check karna hai";
  if (value.length < 4) return "Text bohot chhota hai, pura message paste karein";
  if (value.length > 5000) return "Message bohot lamba hai, 5000 haroof tak paste karein";
  if (inputType && !["message", "link", "call"].includes(inputType)) {
    return "Check ki qisam message, link ya call mein se chunein";
  }
  return null;
}
