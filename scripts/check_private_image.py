#!/usr/bin/env python3
"""Verify an ACR/GHCR image cannot be pulled with anonymous registry credentials."""
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request


ACCEPT = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"


def image_parts(image):
    match = re.fullmatch(r"(ghcr\.io|[a-z0-9.-]+\.aliyuncs\.com)/([a-z0-9][a-z0-9_.-]*/[a-z0-9][a-z0-9_.-]*)", image)
    if not match:
        raise ValueError("Expected a full ACR or GHCR namespace/repository image")
    return match.groups()


def denied(error):
    return error.code in (401, 403)


def main():
    registry, repository = image_parts(os.environ["IMAGE_REPOSITORY"])
    tag = os.environ["IMAGE_TAG"]
    if not re.fullmatch(r"sha-[0-9a-f]{40}", tag):
        raise ValueError("Expected a full commit SHA tag")
    url = "https://" + registry + "/v2/" + repository + "/manifests/" + tag
    request = urllib.request.Request(url, headers={"Accept": ACCEPT})
    try:
        with urllib.request.urlopen(request, timeout=20):
            pass
    except urllib.error.HTTPError as error:
        if not denied(error):
            raise
        challenge = error.headers.get("WWW-Authenticate", "")
        if not challenge:
            raise RuntimeError("Registry denied access without an authentication challenge") from None
        if challenge.lower().startswith("basic "):
            print("Anonymous manifest access denied; image remains private.")
            return
        if not challenge.lower().startswith("bearer "):
            raise RuntimeError("Unsupported registry authentication challenge") from None
        fields = urllib.request.parse_keqv_list(urllib.request.parse_http_list(challenge[7:]))
        realm = urllib.parse.urlparse(fields.get("realm", ""))
        if realm.scheme != "https" or not realm.hostname or realm.username or realm.password:
            raise ValueError("Invalid registry token endpoint")
        if realm.hostname != registry and not realm.hostname.endswith(".aliyuncs.com"):
            raise ValueError("Unexpected registry token endpoint")
        query = urllib.parse.parse_qsl(realm.query)
        query.extend({"service": fields.get("service", registry), "scope": "repository:" + repository + ":pull"}.items())
        token_url = urllib.parse.urlunparse(realm._replace(query=urllib.parse.urlencode(query)))
        try:
            with urllib.request.urlopen(token_url, timeout=20) as response:
                payload = json.load(response)
        except urllib.error.HTTPError as token_error:
            if not denied(token_error):
                raise
            print("Anonymous registry token denied; image remains private.")
            return
        token = payload.get("token") or payload.get("access_token")
        if not isinstance(token, str) or not token:
            raise RuntimeError("Registry returned no anonymous token")
        request.add_header("Authorization", "Bearer " + token)
        try:
            with urllib.request.urlopen(request, timeout=20):
                pass
        except urllib.error.HTTPError as manifest_error:
            if not denied(manifest_error):
                raise
            print("Anonymous manifest access denied; image remains private.")
            return
    raise RuntimeError("Image can be pulled anonymously; make the repository private")


if __name__ == "__main__":
    main()
