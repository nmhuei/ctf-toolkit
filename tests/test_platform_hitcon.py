"""Unit test for HITCON CTF platform adapter."""
from unittest.mock import MagicMock
from ctf_downloader.platforms.registry import get_spec


def test_platform_lifecycle():
    base_url = "https://ctf2026.hitcon.org"

    # Setup session mock
    session = MagicMock()
    session.cookies = {"csrftoken": "mock_csrf_token"}

    resp_dash = MagicMock()
    resp_dash.status_code = 200
    resp_dash.text = """
    <html>
      <head><title>HITCON CTF 2026</title></head>
      <body>
        <a href="/team/">USTH_Ex0dia</a>
        <script>window.__SITE_CONFIG__ = { teamId: 540 };</script>
      </body>
    </html>
    """

    resp_challs = MagicMock()
    resp_challs.status_code = 200
    resp_challs.json.return_value = [
        {
            "id": 1,
            "name": "Welcome",
            "category": "welcome",
            "score": 50,
            "description": "Welcome to HITCON CTF!",
            "author": "HITCON",
            "solved": False,
            "solved_times": 400,
        },
        {
            "id": 7,
            "name": "vulcreator",
            "category": "pwn",
            "score": 500,
            "description": "nc pwn.hitconctf.com 1337\n[vulcreator.tar.gz](https://ctf2026attach.hitconctf.com/abc/vulcreator.tar.gz)",
            "author": "Angelboy",
            "solved": False,
            "solved_times": 1,
        },
    ]

    resp_content = MagicMock()
    resp_content.status_code = 200
    resp_content.json.return_value = {
        "content": "Welcome to HITCON CTF!\n\n[//]: # (hitcon{welcome_flag})"
    }

    resp_submit_ok = MagicMock()
    resp_submit_ok.status_code = 200
    resp_submit_ok.json.return_value = {"result": "ok", "id": 1}

    resp_submit_dup = MagicMock()
    resp_submit_dup.status_code = 200
    resp_submit_dup.json.return_value = {"result": "duplicated", "id": 1}

    resp_submit_wrong = MagicMock()
    resp_submit_wrong.status_code = 200
    resp_submit_wrong.json.return_value = {"result": "wrong", "id": 1}

    resp_scoreboard = MagicMock()
    resp_scoreboard.status_code = 200
    resp_scoreboard.json.return_value = {
        "teamstat": [
            {"id": 540, "name": "USTH_Ex0dia", "score": 50},
            {"id": 785, "name": "TeamH4C", "score": 2000},
        ]
    }

    def fake_get(url, **kwargs):
        if url.endswith("/dashboard/"):
            return resp_dash
        if "challenge_data" in url:
            return resp_challs
        if "challenges/1/content" in url:
            return resp_content
        if "scoreboard_data" in url:
            return resp_scoreboard
        return None

    session.get.side_effect = fake_get
    session.post.return_value = resp_submit_ok

    spec = get_spec("hitcon")
    platform = spec.cls(base_url, session)

    # 1. Test authentication
    assert platform.authenticate() is True
    assert platform.ctf_info.team_name == "USTH_Ex0dia"
    assert platform.ctf_info.team_id == 540

    # 2. Test challenges fetching
    challs = platform.fetch_challenges()
    assert len(challs) == 2
    assert challs[0].id == "1"
    assert challs[0].name == "Welcome"
    assert challs[0].category == "welcome"
    assert challs[0].points == 50
    assert "hitcon{welcome_flag}" in challs[0].description

    assert challs[1].id == "7"
    assert challs[1].name == "vulcreator"
    assert challs[1].points == 500
    assert challs[1].connection_info == "nc pwn.hitconctf.com 1337"
    assert len(challs[1].files) == 1
    assert challs[1].files[0][0] == "https://ctf2026attach.hitconctf.com/abc/vulcreator.tar.gz"

    # 3. Test attachment URL resolution
    assert (
        platform.get_full_file_url("files/welcome.txt")
        == "https://ctf2026.hitcon.org/files/welcome.txt"
    )

    # 4. Test flag submission
    ok, msg = platform.submit_flag("1", "hitcon{correct}")
    assert ok is True
    assert platform.last_verdict == "correct"

    session.post.return_value = resp_submit_dup
    ok, msg = platform.submit_flag("1", "hitcon{dup}")
    assert ok is True
    assert platform.last_verdict == "already_solved"

    session.post.return_value = resp_submit_wrong
    ok, msg = platform.submit_flag("1", "hitcon{wrong}")
    assert ok is False
    assert platform.last_verdict == "incorrect"

    # 5. Test scoreboard
    score_data = platform.fetch_scoreboard()
    assert score_data["my_team"] == "USTH_Ex0dia"
    assert score_data["my_rank"] == 1
    assert score_data["my_score"] == 50
    assert score_data["total_teams"] == 2
