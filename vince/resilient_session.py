#########################################################################
# VINCE
#
# Copyright 2023 Carnegie Mellon University.
#
# NO WARRANTY. THIS CARNEGIE MELLON UNIVERSITY AND SOFTWARE ENGINEERING
# INSTITUTE MATERIAL IS FURNISHED ON AN "AS-IS" BASIS. CARNEGIE MELLON
# UNIVERSITY MAKES NO WARRANTIES OF ANY KIND, EITHER EXPRESSED OR IMPLIED,
# AS TO ANY MATTER INCLUDING, BUT NOT LIMITED TO, WARRANTY OF FITNESS FOR
# PURPOSE OR MERCHANTABILITY, EXCLUSIVITY, OR RESULTS OBTAINED FROM USE OF THE
# MATERIAL. CARNEGIE MELLON UNIVERSITY DOES NOT MAKE ANY WARRANTY OF ANY KIND
# WITH RESPECT TO FREEDOM FROM PATENT, TRADEMARK, OR COPYRIGHT INFRINGEMENT.
#
# Released under a MIT (SEI)-style license, please see license.txt or contact
# permission@sei.cmu.edu for full terms.
#
# [DISTRIBUTION STATEMENT A] This material has been approved for public
# release and unlimited distribution.  Please see Copyright notice for non-US
# Government use and distribution.
#
# Carnegie Mellon®, CERT® and CERT Coordination Center® are registered in the
# U.S. Patent and Trademark Office by Carnegie Mellon University.
#
# This Software includes and/or makes use of Third-Party Software each subject
# to its own license.
#
# DM21-1126
########################################################################
"""
Login-loop mitigation: a database session backend that re-checks
before believing a "no such session" result.

Background: under some still-unexplained condition ("condition X"), a request
carrying a valid sessionid cookie intermittently reads its session row as
MISSING even though the row is present and authenticated. Django then treats
the user as anonymous, redirects to /login/, and SessionMiddleware wipes the
cookie -- forcing a full password+MFA re-login (the "login loop"). Diagnostics
(Session-bounce replay_load) showed an immediate second read finds the row.

This backend retries the lookup up to _LOAD_RETRIES times, immediately (NO
sleep: sleeping blocks a gunicorn worker and could worsen DB contention), only
when the browser sent a session key AND the row was not found. Genuine
logouts/expiries still miss on every attempt and behave exactly as before.

Enable with SESSION_ENGINE = "vince.resilient_session".

CloudWatch (all tagged [LOGINLOOP]):
  "Session-load retry RESCUED"   -> a spurious miss was recovered (fix working)
  "Session-load retry EXHAUSTED" -> every attempt missed (real expiry/logout,
                                    or a sustained condition-X episode)
"""
import logging
import os
import socket
import time

from django.contrib.sessions.backends.db import SessionStore as DBSessionStore

logger = logging.getLogger(__name__)
logger.setLevel(logging.DEBUG)


def _server_id():
    try:
        return f"{socket.gethostname()}:{os.getpid()}"
    except Exception:
        return "UNKNOWN"


class SessionStore(DBSessionStore):
    # Extra immediate attempts after the first miss.
    _LOAD_RETRIES = 2

    def _get_session_from_db(self):
        key = self.session_key
        s = super()._get_session_from_db()
        # Found it, or there was no cookie key to look up (new visitor): fast path.
        if s is not None or key is None:
            return s

        start = time.monotonic()
        for attempt in range(1, self._LOAD_RETRIES + 1):
            # super() nulled the key on the miss; restore it and look again.
            self._session_key = key
            s = super()._get_session_from_db()
            if s is not None:
                self._log(
                    f"[LOGINLOOP] Session-load retry RESCUED: session_key={key!r}, "
                    f"attempt={attempt}/{self._LOAD_RETRIES}, "
                    f"elapsed_ms={(time.monotonic() - start) * 1000:.1f}, server={_server_id()}"
                )
                return s

        # Every attempt missed: genuinely absent (or a sustained episode).
        # super() has already left session_key as None -> normal anonymous path.
        self._log(
            f"[LOGINLOOP] Session-load retry EXHAUSTED: session_key={key!r}, "
            f"attempts={self._LOAD_RETRIES + 1}, "
            f"elapsed_ms={(time.monotonic() - start) * 1000:.1f}, db={self._read_db()!r}, "
            f"server={_server_id()}"
        )
        return None

    def _read_db(self):
        """The database alias the session was looked up in (None = 'default')."""
        try:
            from django.db import router
            return router.db_for_read(self.model)
        except Exception:
            return "UNKNOWN"

    @staticmethod
    def _log(msg):
        # Logging must never break session loading.
        try:
            logger.debug(msg)
        except Exception:
            pass
