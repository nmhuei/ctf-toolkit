"""HITCON CTF Platform Adapter."""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlsplit
from bs4 import BeautifulSoup
from rich.markup import escape

from .base import BasePlatform, safe_get, safe_get_json
from .registry import register
from ..extractors.link_extractor import LinkExtractor
from ..models import Challenge
from ..utils.logger import Logger


def probe_hitcon_challs(origin: str, session, info, done: set) -> bool:
    """Probe /dashboard/challenge_data endpoint for HITCON CTF platform."""
    if "hitcon_challs" in done:
        return False
    done.add("hitcon_challs")
    try:
        resp = session.get(f"{origin}/dashboard/challenge_data", timeout=5)
        if resp.status_code == 200:
            data = resp.json()
            if isinstance(data, list):
                info.capabilities["scoreboard"] = True
                info.add_signal(
                    f"GET /dashboard/challenge_data -> HITCON CTF challenges ({len(data)} challenges)"
                )
                return True
        elif resp.status_code == 401:
            data = resp.json()
            if isinstance(data, dict) and data.get("detail") == "Unauthorized":
                info.capabilities["scoreboard"] = True
                info.add_signal("GET /dashboard/challenge_data -> HITCON CTF (Unauthorized)")
                return True
    except Exception:
        pass
    return False


@register(
    "hitcon",
    label="HITCON CTF",
    throttle=2.0,
    html_markers=("HITCON CTF", "hitcon.org", "hitconctf.com", "/dashboard/challenge_data"),
    cookie_hints=("csrftoken",),
    probes=(probe_hitcon_challs,),
    supports_container=False,
    supports_scoreboard=True,
)
class HitconAdapter(BasePlatform):
    """Platform driver for HITCON CTF."""

    @property
    def root_url(self) -> str:
        parsed = urlsplit(self.base_url)
        return f"{parsed.scheme}://{parsed.netloc}"

    def _extract_meta(self) -> None:
        """Extract team and contest info from /dashboard/ or /team/."""
        try:
            resp = safe_get(self.session, f"{self.root_url}/dashboard/", timeout=10)
            if resp and resp.status_code == 200:
                soup = BeautifulSoup(resp.text, "html.parser")
                title_tag = soup.find("title")
                if title_tag:
                    self.ctf_info.title = title_tag.get_text(strip=True)
                team_link = soup.find("a", href="/team/")
                if team_link:
                    self.ctf_info.team_name = team_link.get_text(strip=True)
                m = re.search(r"teamId:\s*(\d+)", resp.text)
                if m:
                    self.ctf_info.team_id = int(m.group(1))
        except Exception:
            pass

    def authenticate(self) -> bool:
        """Validate active session credentials."""
        self._extract_meta()
        url = f"{self.root_url}/dashboard/challenge_data"
        data, status = safe_get_json(self.session, url, statuses=(200, 401, 403))
        if status == 200 and isinstance(data, list):
            team_str = f" (Team: {self.ctf_info.team_name})" if self.ctf_info.team_name else ""
            Logger.success(f"Đã xác thực thành công HITCON CTF{escape(str(team_str))}")
            return True
        Logger.error("Xác thực thất bại trên HITCON CTF. Hãy kiểm tra lại Cookie/Session.")
        return False

    def fetch_challenges(self) -> List[Challenge]:
        """Fetch and normalize challenges into Challenge dataclass instances."""
        url = f"{self.root_url}/dashboard/challenge_data"
        data, status = safe_get_json(self.session, url, statuses=(200,))
        if not data or not isinstance(data, list):
            Logger.error("Không tải được challenges từ /dashboard/challenge_data")
            return []

        challenges: List[Challenge] = []
        for item in data:
            if not isinstance(item, dict):
                continue
            cid = str(item.get("id", ""))
            name = str(item.get("name", f"Challenge {cid}"))
            category = str(item.get("category", "Misc"))
            points = int(item.get("score") or item.get("points") or 0)
            description = str(item.get("description", ""))

            # If welcome challenge or if description has extra content from content endpoint:
            if category.lower() == "welcome" or not description:
                try:
                    c_data, c_status = safe_get_json(
                        self.session,
                        f"{self.root_url}/dashboard/challenges/{cid}/content",
                        statuses=(200,),
                    )
                    if c_status == 200 and isinstance(c_data, dict) and c_data.get("content"):
                        description = c_data["content"]
                except Exception:
                    pass

            solved_by_me = bool(item.get("solved", False))
            solves_count = int(item.get("solved_times") or 0)
            author = item.get("author")

            # Extract links & files
            extracted_links = LinkExtractor.extract_links_and_files(description, self.root_url)
            files_list = []
            for l in extracted_links:
                if l.is_downloadable or "ctf2026attach" in l.url or "attach" in l.url:
                    url_fn = l.url.split("/")[-1].split("?")[0]
                    fn = l.filename_hint or (url_fn if "." in url_fn else url_fn)
                    files_list.append((self.get_full_file_url(l.url), fn))

            # Extract connection info
            conns = LinkExtractor.extract_connection_info(description)
            connection_str = None
            if conns:
                connection_str = "\n".join(c.raw_command for c in conns if c.raw_command)

            ch = Challenge(
                id=cid,
                name=name,
                category=category,
                points=points,
                description=description,
                author=author,
                files=files_list,
                connection_info=connection_str,
                solved_by_me=solved_by_me,
                solves_count=solves_count,
            )
            challenges.append(ch)

        Logger.success(f"Đã chuẩn hóa thành công {len(challenges)} challenges từ HITCON CTF.")
        return challenges

    def get_full_file_url(self, file_path: str) -> str:
        """Convert relative attachment path to full URL."""
        if file_path.startswith(("http://", "https://")):
            return file_path
        return urljoin(f"{self.root_url}/", file_path.lstrip("/"))

    def submit_flag(self, challenge_id: Any, flag: str) -> Tuple[bool, str]:
        """Submit flag and return (is_correct, response_message)."""
        url = f"{self.root_url}/dashboard/submit_flag"
        headers = {
            "Content-Type": "application/x-www-form-urlencoded",
            "Referer": f"{self.root_url}/dashboard/",
        }
        csrf = None
        try:
            csrf = self.session.cookies.get("csrftoken")
        except Exception:
            pass
        if csrf:
            headers["X-CSRFToken"] = csrf

        payload = {"flag": flag.strip(), "id": str(challenge_id)}
        try:
            resp = self.session.post(url, data=payload, headers=headers, timeout=10)
            if resp.status_code != 200:
                if resp.status_code == 429:
                    self.last_verdict = "ratelimited"
                elif resp.status_code in (401, 403):
                    self.last_verdict = "auth_failed"
                else:
                    self.last_verdict = "unknown"
                return False, f"HTTP {resp.status_code}: {resp.text}"

            data = resp.json()
            res = data.get("result")
            if res == "duplicated":
                self.last_verdict = "already_solved"
                return True, "Flag already submitted (duplicated)."
            elif res == "wrong":
                self.last_verdict = "incorrect"
                return False, "Wrong flag."
            else:
                self.last_verdict = "correct"
                return True, "Correct flag!"
        except Exception as e:
            self.last_verdict = "unknown"
            return False, f"Submit error: {e}"

    def fetch_scoreboard(self, if_none_match: Optional[str] = None) -> Dict[str, Any]:
        """Fetch scoreboard data from /dashboard/scoreboard_data."""
        result = {
            "title": self.ctf_info.title or "HITCON CTF Scoreboard",
            "my_team": self.ctf_info.team_name,
            "my_user": self.ctf_info.user_name,
            "my_rank": None,
            "my_score": None,
            "total_teams": 0,
            "standings": [],
            "_http_status": None,
            "_etag": None,
            "_retry_after": None,
            "_not_modified": False,
        }

        try:
            req_headers = {"If-None-Match": if_none_match} if if_none_match else {}
            resp = self.session.get(
                f"{self.root_url}/dashboard/scoreboard_data",
                timeout=15,
                headers=req_headers,
            )
            result["_http_status"] = resp.status_code
            resp_headers = getattr(resp, "headers", None) or {}
            result["_etag"] = resp_headers.get("ETag") or if_none_match
            result["_retry_after"] = resp_headers.get("Retry-After")
            if resp.status_code == 304:
                result["_not_modified"] = True
                return result
            if resp.status_code == 200:
                data = resp.json()
                teamstats = data.get("teamstat", []) if isinstance(data, dict) else []
                result["total_teams"] = len(teamstats)
                for idx, team in enumerate(teamstats, start=1):
                    tname = team.get("name")
                    tid = team.get("id")
                    score = team.get("score", 0)
                    standing_entry = {
                        "rank": idx,
                        "team": tname,
                        "score": score,
                    }
                    result["standings"].append(standing_entry)
                    if (self.ctf_info.team_name and tname == self.ctf_info.team_name) or (
                        self.ctf_info.team_id and tid == self.ctf_info.team_id
                    ):
                        result["my_rank"] = idx
                        result["my_score"] = score
        except Exception:
            pass
        return result
