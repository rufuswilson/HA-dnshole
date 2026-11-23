"""Curated provider URLs; list contents are fetched from their publishers."""

BLOCKLIST_PROJECT = {
    name: f"https://blocklistproject.github.io/Lists/{path}.txt"
    for name, path in {
        "abuse": "abuse", "ads": "ads", "crypto": "crypto", "drugs": "drugs",
        "facebook": "facebook", "fraud": "fraud", "gambling": "gambling",
        "malware": "malware", "phishing": "phishing", "piracy": "piracy",
        "porn": "porn", "ransomware": "ransomware", "redirect": "redirect",
        "scam": "scam", "tiktok": "tiktok", "torrent": "torrent",
        "tracking": "tracking", "twitter": "twitter", "basic_beta": "basic",
        "smart_tv_beta": "smart-tv", "vaping_beta": "vaping", "whatsapp_beta": "whatsapp",
    }.items()
}

HAGEZI = {
    name: f"https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/{path}-onlydomains.txt"
    for name, path in {
        "multi_light": "light", "multi_normal": "multi", "multi_pro": "pro",
        "multi_pro_mini": "pro.mini", "multi_pro_plus": "pro.plus",
        "multi_pro_plus_mini": "pro.plus.mini", "multi_ultimate": "ultimate",
        "multi_ultimate_mini": "ultimate.mini", "threat_medium": "tif.medium",
        "threat_mini": "tif.mini", "fake": "fake", "popup_ads": "popupads",
        "dynamic_dns": "dyndns", "badware_hoster": "hoster",
        "doh": "doh", "doh_vpn_proxy": "doh-vpn-proxy-bypass",
        "no_safesearch": "nosafesearch", "url_shortener": "urlshortener",
        "anti_piracy": "anti.piracy", "gambling": "gambling",
        "gambling_medium": "gambling.medium", "gambling_mini": "gambling.mini",
        "social": "social", "adult": "nsfw", "native_amazon": "native.amazon",
        "native_apple": "native.apple", "native_huawei": "native.huawei",
        "native_lg": "native.lgwebos", "native_oppo_realme": "native.oppo-realme",
        "native_roku": "native.roku", "native_samsung": "native.samsung",
        "native_tiktok": "native.tiktok", "native_tiktok_extended": "native.tiktok.extended",
        "native_vivo": "native.vivo", "native_windows_office": "native.winoffice",
        "native_xiaomi": "native.xiaomi",
    }.items()
}

CATALOGS = {"blocklist_project": BLOCKLIST_PROJECT, "hagezi": HAGEZI}
