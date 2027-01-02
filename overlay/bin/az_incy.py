"""One INCY subscription per connection-page capability. Never persist keys here."""
import base64
import re
import time
from urllib.parse import urlsplit

import az_clients as registry


def token(grant):
    # A subscriber must not be able to derive the page URL or sibling downloads.
    return registry.fingerprint("incy-v1", grant["token"])


def vless(snapshot, row, page, mode):
    """Select the exact live group advertised by this page, never a user's wider group."""
    if row.get("hwid") or not snapshot.get("ready"):
        return None
    data = snapshot["feed"]
    user = snapshot["users"][row["name"]]
    access = user.get("hub_access", {})
    q = user.get("quota", {})
    if (user.get("device_binding") or access.get("paused") or "happ" not in user.get("page_apps", ["happ"])
            or any(t and t <= time.time() for t in (user["expires"], access.get("until")))
            or (q and q["up"] + q["down"] >= q["limit"])):
        return None
    modes = {"az", "vpn"} if mode == "both" else {mode}
    if modes.intersection(access.get("disabled_modes", [])):
        return None
    # Prefer the narrow URL when a dual-mode page is temporarily narrowed.
    for app, kind, scope, url, *_ in page.get("combined", []):
        if app != "happ" or kind != "all" or scope != mode:
            continue
        path = "/" + urlsplit(url).path.rsplit("/", 1)[-1]
        if not re.fullmatch("/[0-9a-f]{64}", path) or path in data.get("_bindings", {}):
            continue
        group = data["groups"][path]
        if (group["target"] != "happ" or group["scope"] != mode
                or (group["expires"] and group["expires"] <= time.time())):
            continue
        specs = group["profiles"]
        if ({p["mode"] for p in specs} == modes
                and all(p["uid"] == user[p["mode"]] for p in specs)):
            if group.get("subscription_points") != user.get("subscription_points"):
                # During a refresh keep the original endpoint, never a removed secondary.
                group = dict(group)
                group.pop("subscription_points", None)
            return group
    return None


class Subscription:
    """Collect only rows admitted by the page and subscription policies."""

    def __init__(self):
        self.vless = []
        self.awg = []
        self.expiry = []
        self.client = ""
        self.modes = set()

    def add(self, snapshot, row, bundle, mode, content, *, allow_awg=False, card=None):
        fmt = bundle.get("format")
        if fmt in ("awg", "am") and allow_awg:
            self.awg.append((bundle["label"], content))
        elif not fmt:
            group = vless(snapshot, row, content, mode)
            if not group:
                return False
            if card and card.get("reserve_dial"):
                import feed
                group = feed.with_reserve(group, feed.reserve_index([card]))
            self.vless.append(group)
        else:
            return False
        # Use the first admitted VLESS name to match its Happ subscription.
        # Never include names from rejected or unshared sibling profiles.
        if not self.client or (not fmt and len(self.vless) == 1):
            self.client = row["name"]
        self.modes.update(("az", "vpn") if mode == "both" else (mode,))
        if bundle.get("expires"):
            self.expiry.append(bundle["expires"])
        return True

    def __bool__(self):
        return bool(self.awg or self.vless)

    def response(self, snapshot, account):
        profiles = []
        if self.vless:
            import feed
            for group in self.vless:
                if group.get("subscription_points") or snapshot["feed"].get("_nginx_stream"):
                    profiles.extend(feed.render_subscription(snapshot["feed"], group))
                else:
                    profiles.extend(feed.render(snapshot["feed"], group))
        if self.awg:
            servers = [dict(name=name, config=base64.urlsafe_b64encode(raw).decode().rstrip("="))
                       for name, raw in self.awg]
            profiles.append(dict(type="amneziawg", version=1, servers=servers))
        # Never present a single protocol's usage as the shared allowance.
        usage = None
        if account.get("limit"):
            usage = dict(limit=account["limit"], up=0, down=account["used"])
        elif len(self.vless) == 1 and not self.awg:
            usage = self.vless[0].get("usage")
        hours = snapshot["feed"]["titles"].get("update_hours", 6) if self.vless else 6
        scope = "both" if len(self.modes) > 1 else next(iter(self.modes))
        return dict(profiles=profiles, expires=min(self.expiry, default=0), usage=usage, update_hours=hours,
                    server=snapshot["server"], client=self.client, scope=scope)
