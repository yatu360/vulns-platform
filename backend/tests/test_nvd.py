from datetime import UTC, datetime, timedelta, timezone

import httpx2
import pytest
from pydantic import SecretStr

from app.config import Settings
from app.nvd import NvdClient, NvdError

START = datetime(2026, 1, 1, tzinfo=UTC)
END = datetime(2026, 1, 2, tzinfo=UTC)


class FakeNvd:
    """Replays queued responses, and a clock that only moves when the client sleeps."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.requests = []
        self.sleeps = []
        self.now = 100.0

    def handle(self, request):
        self.requests.append(request)
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds

    def client(self, api_key=None, **kwargs):
        return NvdClient(
            api_key,
            transport=httpx2.MockTransport(self.handle),
            sleep=self.sleep,
            clock=lambda: self.now,
            **kwargs,
        )

    def params(self, name):
        return [request.url.params.get(name) for request in self.requests]


def page(*ids, total):
    return httpx2.Response(
        200, json={"totalResults": total, "vulnerabilities": [{"cve": {"id": i}} for i in ids]}
    )


def test_follows_pages_and_returns_raw_records():
    nvd = FakeNvd(page("CVE-1", "CVE-2", total=3), page("CVE-3", total=3))

    records = list(nvd.client(page_size=2).iter_cves(START, END))

    assert records == [{"id": "CVE-1"}, {"id": "CVE-2"}, {"id": "CVE-3"}]
    assert nvd.params("startIndex") == ["0", "2"]
    assert nvd.params("resultsPerPage") == ["2", "2"]


def test_pages_are_fetched_lazily():
    nvd = FakeNvd(page("CVE-1", total=2), page("CVE-2", total=2))

    records = nvd.client(page_size=1).iter_cves(START, END)
    assert nvd.requests == []
    next(records)
    assert len(nvd.requests) == 1


def test_no_results():
    assert list(FakeNvd(page(total=0)).client().iter_cves(START, END)) == []


def test_dates_are_sent_in_utc_for_the_chosen_field():
    nvd = FakeNvd(page(total=0), page(total=0))
    client = nvd.client()
    start = datetime(2026, 1, 1, 2, tzinfo=timezone(timedelta(hours=2)))

    list(client.iter_cves(start, END))
    list(client.iter_cves(start, END, date_field="published"))

    assert nvd.params("lastModStartDate") == ["2026-01-01T00:00:00.000+00:00", None]
    assert nvd.params("lastModEndDate") == ["2026-01-02T00:00:00.000+00:00", None]
    assert nvd.params("pubStartDate") == [None, "2026-01-01T00:00:00.000+00:00"]
    assert nvd.params("pubEndDate") == [None, "2026-01-02T00:00:00.000+00:00"]


def test_long_ranges_are_split_into_120_day_windows():
    nvd = FakeNvd(page("CVE-1", total=1), page("CVE-2", total=1))

    records = list(nvd.client().iter_cves(START, START + timedelta(days=150)))

    assert [record["id"] for record in records] == ["CVE-1", "CVE-2"]
    assert nvd.params("lastModStartDate") == [
        "2026-01-01T00:00:00.000+00:00",
        "2026-05-01T00:00:00.001+00:00",
    ]
    assert nvd.params("lastModEndDate") == [
        "2026-05-01T00:00:00.000+00:00",
        "2026-05-31T00:00:00.000+00:00",
    ]


@pytest.mark.parametrize(
    ("start", "end"),
    [(END, START), (START, START), (START.replace(tzinfo=None), END)],
)
def test_invalid_bounds_are_rejected_before_any_request(start, end):
    nvd = FakeNvd()
    with pytest.raises(ValueError):
        nvd.client().iter_cves(start, end)
    assert nvd.requests == []


@pytest.mark.parametrize(("api_key", "interval"), [(None, 6.0), ("secret", 0.6)])
def test_requests_are_spaced_to_respect_the_rate_limit(api_key, interval):
    nvd = FakeNvd(page("CVE-1", total=2), page("CVE-2", total=2))

    list(nvd.client(api_key, page_size=1).iter_cves(START, END))

    assert nvd.sleeps == [pytest.approx(interval)]
    assert nvd.requests[0].headers.get("apiKey") == api_key


@pytest.mark.parametrize("key", [None, ""])
def test_api_key_is_optional_in_settings(key):
    settings = Settings(_env_file=None, nvd_api_key=key)
    with NvdClient.from_settings(settings) as client:
        assert "apiKey" not in client._http.headers


def test_api_key_is_read_from_settings():
    settings = Settings(_env_file=None, nvd_api_key=SecretStr("secret"))
    with NvdClient.from_settings(settings) as client:
        assert client._http.headers["apiKey"] == "secret"


@pytest.mark.parametrize(
    "failure",
    [
        httpx2.Response(403),
        httpx2.Response(429),
        httpx2.Response(503),
        httpx2.Response(200, text="{truncated"),
        httpx2.ReadTimeout("timed out"),
        httpx2.ConnectError("refused"),
    ],
    ids=["403", "429", "503", "bad-json", "timeout", "connection"],
)
def test_temporary_failures_are_retried(failure):
    nvd = FakeNvd(failure, page("CVE-1", total=1))
    assert list(nvd.client().iter_cves(START, END)) == [{"id": "CVE-1"}]
    assert nvd.sleeps == [6.0]


def test_retries_back_off_and_stop():
    nvd = FakeNvd(*[httpx2.Response(503) for _ in range(5)])
    with pytest.raises(NvdError, match="after 5 attempts .HTTP 503"):
        list(nvd.client("secret").iter_cves(START, END))
    assert nvd.sleeps == [6.0, 12.0, 24.0, 48.0]


@pytest.mark.parametrize(("header", "delay"), [("20", 20.0), ("9999", 60.0), ("soon", 6.0)])
def test_retry_after_is_honoured_up_to_a_limit(header, delay):
    nvd = FakeNvd(httpx2.Response(429, headers={"Retry-After": header}), page(total=0))
    list(nvd.client().iter_cves(START, END))
    assert nvd.sleeps == [delay]


def test_rejected_requests_are_not_retried_and_show_the_nvd_message():
    nvd = FakeNvd(httpx2.Response(404, headers={"message": "Invalid apiKey."}))
    with pytest.raises(NvdError, match="Invalid apiKey") as error:
        list(nvd.client("secret").iter_cves(START, END))
    assert len(nvd.requests) == 1
    assert "secret" not in str(error.value)


@pytest.mark.parametrize(
    "response",
    [httpx2.Response(200, json={}), httpx2.Response(200, json=[]), page(total=5)],
    ids=["missing-fields", "not-an-object", "empty-page"],
)
def test_unusable_responses_raise_instead_of_losing_records(response):
    with pytest.raises(NvdError):
        list(FakeNvd(response).client().iter_cves(START, END))


def test_warns_when_results_change_during_download(caplog):
    nvd = FakeNvd(page("CVE-1", total=3), page("CVE-2", total=2))
    list(nvd.client(page_size=1).iter_cves(START, END))
    assert "results changed" in caplog.text
