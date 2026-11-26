"""Unit tests for the NVD API HTTP client."""

from unittest.mock import Mock

import pytest
import requests

from labs.lab04 import api_client


def test_build_headers_without_key() -> None:
    assert api_client.build_headers() == {"Accept": "application/json"}


@pytest.mark.parametrize("blank_key", ["", "   ", "\t\n"])
def test_build_headers_ignores_blank_key(
    monkeypatch: pytest.MonkeyPatch,
    blank_key: str,
) -> None:
    monkeypatch.setenv("NVD_API_KEY", blank_key)
    assert api_client.build_headers() == {"Accept": "application/json"}


def test_build_headers_strips_and_includes_fake_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NVD_API_KEY", "  fake-test-key-001  ")
    assert api_client.build_headers() == {
        "Accept": "application/json",
        "apiKey": "fake-test-key-001",
    }


def test_fetch_response_uses_expected_request_without_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    payload = {"startIndex": 0, "totalResults": 0, "vulnerabilities": []}
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = payload
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    assert api_client.fetch_response("CVE-2099-10001") == payload
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )
    response.raise_for_status.assert_called_once_with()


def test_fetch_response_sends_api_key_header(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("NVD_API_KEY", "fake-key-xyz")
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.return_value = {"vulnerabilities": []}
    fake_get = Mock(return_value=response)
    monkeypatch.setattr(api_client.requests, "get", fake_get)

    api_client.fetch_response("CVE-2099-10001")
    fake_get.assert_called_once_with(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params={"cveId": "CVE-2099-10001"},
        headers={"Accept": "application/json", "apiKey": "fake-key-xyz"},
        timeout=(3.05, 10),
        allow_redirects=False,
    )


def test_fetch_response_http_error(monkeypatch: pytest.MonkeyPatch) -> None:
    response = Mock(spec=requests.Response)
    response.status_code = 404
    response.raise_for_status.side_effect = requests.exceptions.HTTPError(
        "404 Client Error",
        response=response,
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.HTTPError):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_response_unexpected_status(monkeypatch: pytest.MonkeyPatch) -> None:
    response = Mock(spec=requests.Response)
    response.status_code = 302
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(api_client.UnexpectedStatusError) as exc_info:
        api_client.fetch_response("CVE-2099-10001")
    assert exc_info.value.status_code == 302


@pytest.mark.parametrize(
    "network_exc",
    [
        requests.exceptions.Timeout("timed out"),
        requests.exceptions.ConnectionError("connection failed"),
    ],
)
def test_fetch_response_network_errors(
    monkeypatch: pytest.MonkeyPatch,
    network_exc: requests.exceptions.RequestException,
) -> None:
    monkeypatch.setattr(api_client.requests, "get", Mock(side_effect=network_exc))

    with pytest.raises(type(network_exc)):
        api_client.fetch_response("CVE-2099-10001")


def test_fetch_response_invalid_json(monkeypatch: pytest.MonkeyPatch) -> None:
    response = Mock(spec=requests.Response)
    response.status_code = 200
    response.json.side_effect = requests.exceptions.JSONDecodeError(
        "Invalid JSON",
        "{",
        1,
    )
    monkeypatch.setattr(api_client.requests, "get", Mock(return_value=response))

    with pytest.raises(requests.exceptions.JSONDecodeError):
        api_client.fetch_response("CVE-2099-10001")
