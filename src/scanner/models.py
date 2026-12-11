from datetime import datetime
from typing import List, Optional, Dict, Any

from pydantic import BaseModel, Field, PrivateAttr


# Mechanisms that represent an actual redirect (as opposed to passive static findings
# such as 'js_obfuscation' or 'static_analysis').
REDIRECT_MECHANISMS = {"http_3xx", "meta_refresh", "js_location"}


class RedirectHop(BaseModel):
    url: str
    status_code: Optional[int] = None
    headers: Dict[str, str] = {}
    # default_factory: a plain `= datetime.now()` is evaluated once at import time.
    timestamp: datetime = Field(default_factory=datetime.now)
    # Observed navigations: 'http_3xx', 'meta_refresh', 'js_location' (the redirects), plus
    # 'client_navigation' (anchor click, form submit, ... informational), 'popup_open' (a
    # window.open / new-tab attempt, blocked; evidence "to" and "trigger": load|click) and
    # 'click_hijack' (the click probe hit no link, yet the page navigated). Neither of the
    # last two is a redirect: they never move final_url.
    # From the landing-page regexes: 'meta_refresh_code', 'js_location_code' (redirect code
    # present but did not fire), 'js_obfuscation', 'clickfix_lure', 'static_analysis'.
    # From the running page (behavior.py): 'page_behavior', with the event id in evidence.
    # From YARA rules over the page, its frames and scripts (yara_scan.py): 'yara_match'.
    mechanism: str
    evidence: Optional[str] = None


class ScanResult(BaseModel):
    target_url: str
    start_time: datetime = Field(default_factory=datetime.now)
    end_time: Optional[datetime] = None
    hops: List[RedirectHop] = []
    malicious_score: float = 0.0
    final_url: Optional[str] = None
    is_redirect_chain_detected: bool = False
    metadata: Dict[str, Any] = {}
    # The load's script_capture.LoadCaptures (script bodies): a private attribute, so it is never
    # part of model_dump() / model_dump_json() or anything stored from them. None until the load ends.
    _script_captures: Any = PrivateAttr(default=None)
