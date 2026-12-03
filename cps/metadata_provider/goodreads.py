import datetime as dt
import json
import math
import os
import random
import re
import threading
import time
from collections import defaultdict
from concurrent.futures.thread import ThreadPoolExecutor
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlencode

from bs4 import BeautifulSoup

from cps import logger
from cps.services.Metadata import Metadata, MetaRecord, MetaSourceInfo

log = logger.create()

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Safari/605.1.15",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:126.0) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36",
]


def _is_waf_challenge(text: str) -> bool:
    return len(text) < 500 or (len(text) < 5000 and ("awsWaf" in text or "verify you are human" in text.lower()))


# Goodreads publishes the language name; calibre-web stores ISO-639 codes.
_LANGUAGE_CODES = {
    "afrikaans": "afr",
    "albanian": "sqi",
    "arabic": "ara",
    "armenian": "hye",
    "azerbaijani": "aze",
    "basque": "eus",
    "bengali": "ben",
    "bulgarian": "bul",
    "catalan": "cat",
    "chinese": "zho",
    "croatian": "hrv",
    "czech": "ces",
    "danish": "dan",
    "dutch": "nld",
    "english": "eng",
    "estonian": "est",
    "finnish": "fin",
    "french": "fra",
    "galician": "glg",
    "georgian": "kat",
    "german": "deu",
    "greek": "ell",
    "gujarati": "guj",
    "hebrew": "heb",
    "hindi": "hin",
    "hungarian": "hun",
    "icelandic": "isl",
    "indonesian": "ind",
    "irish": "gle",
    "italian": "ita",
    "japanese": "jpn",
    "kannada": "kan",
    "korean": "kor",
    "latin": "lat",
    "latvian": "lav",
    "lithuanian": "lit",
    "macedonian": "mkd",
    "malay": "msa",
    "malayalam": "mal",
    "marathi": "mar",
    "middle english": "enm",
    "nepali": "nep",
    "norwegian": "nor",
    "persian": "fas",
    "polish": "pol",
    "portuguese": "por",
    "punjabi": "pan",
    "romanian": "ron",
    "russian": "rus",
    "serbian": "srp",
    "slovak": "slk",
    "slovenian": "slv",
    "spanish": "spa",
    "swahili": "swa",
    "swedish": "swe",
    "tagalog": "tgl",
    "tamil": "tam",
    "telugu": "tel",
    "thai": "tha",
    "turkish": "tur",
    "ukrainian": "ukr",
    "urdu": "urd",
    "vietnamese": "vie",
    "welsh": "cym",
}


def _language_code_from_name(name) -> Optional[str]:
    """Map a Goodreads language name to an ISO-639-3 code calibre-web accepts."""
    if not isinstance(name, str):
        return None
    name = name.strip().lower()
    if not name:
        return None
    if name in _LANGUAGE_CODES:
        return _LANGUAGE_CODES[name]
    # Fall back to the first listed language for compound labels such as
    # "English (British)" or "Spanish; Castilian".
    head = re.split(r"[(;,]" , name)[0].strip()
    return _LANGUAGE_CODES.get(head)


class GoodreadsSession:
    _instance = None
    _lock = threading.Lock()

    def __new__(cls):
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        with self._lock:
            if self._initialized:
                return
            self._pw_lock = threading.Lock()
            self._browser_failed = False
            self._session_dir = self._resolve_session_dir()
            try:
                self._session_dir.mkdir(parents=True, exist_ok=True)
            except OSError as e:
                log.warning(
                    "Goodreads: session dir %s unavailable: %s", self._session_dir, e
                )
            self._cookie_file = self._session_dir / "cookies.json"
            self._user_data_dir = str(self._session_dir / "browser_profile")
            self._playwright = None
            self._browser = None
            self._page = None
            self._scraper = None
            self._make_scraper()
            # Set last: other threads block on _lock until setup is complete.
            self._initialized = True

    @staticmethod
    def _resolve_session_dir():
        candidates = [
            Path(os.path.expanduser("~/.goodreads_session")),
            Path("/config/goodreads_session"),
            Path("/tmp/goodreads_session"),
        ]
        for path in candidates:
            try:
                path.mkdir(parents=True, exist_ok=True)
                return path
            # A read-only mount raises EROFS, ENOTDIR or ENOSPC rather than
            # PermissionError; none of them may escape into a request handler.
            except OSError as e:
                log.debug("Goodreads: unusable session dir %s: %s", path, e)
                continue
        return candidates[-1]

    def _make_scraper(self):
        try:
            import cloudscraper

            scraper = cloudscraper.create_scraper(
                browser={"browser": "chrome", "platform": "windows", "mobile": False}
            )
            for c in self._load_cookies():
                if not isinstance(c, dict):
                    continue
                domain = c.get("domain")
                name = c.get("name")
                if not isinstance(domain, str) or not isinstance(name, str):
                    continue
                if "goodreads.com" not in domain:
                    continue
                try:
                    scraper.cookies.set(
                        name, c.get("value", ""), domain=domain, path=c.get("path", "/")
                    )
                except Exception:
                    pass
            self._scraper = scraper
        except Exception as e:
            # Never let scraper construction escape into a request handler.
            log.warning("Goodreads: could not build scraper: %s", e)
            self._scraper = None

    def _load_cookies(self) -> list:
        try:
            if self._cookie_file.exists():
                cookies = json.loads(self._cookie_file.read_text())
                return cookies if isinstance(cookies, list) else []
        except (OSError, ValueError) as e:
            log.warning("Goodreads: could not read cookie file: %s", e)
        return []

    def _save_cookies(self, cookies: list):
        # Write atomically: readers may be running concurrently. The file holds
        # a live _session_id2, so keep it private to the service account.
        tmp_path = self._cookie_file.with_suffix(".json.tmp")
        try:
            fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(json.dumps(cookies, indent=2))
            os.replace(tmp_path, self._cookie_file)
        except OSError as e:
            log.warning("Goodreads: could not save cookies: %s", e)
            try:
                tmp_path.unlink()
            except OSError:
                pass

    def _try_cloudscraper(
        self, url: str, params: Optional[dict] = None, json_response: bool = False
    ) -> Optional[str]:
        try:
            if self._scraper is None:
                self._make_scraper()
            scraper = self._scraper
            if scraper is None:
                return None
            headers = {
                "User-Agent": random.choice(_USER_AGENTS),
                "Accept-Language": "en-US,en;q=0.9",
                "Accept": "application/json, text/plain, */*"
                if json_response
                else "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            }
            # Pass headers per request instead of mutating the shared session:
            # several worker threads use this scraper concurrently.
            resp = scraper.get(url, params=params, headers=headers, timeout=20)
            if resp.status_code != 200:
                log.debug("Goodreads: HTTP %d on %s", resp.status_code, url)
                return None
            if json_response:
                # JSON endpoints (e.g. book/auto_complete) legitimately return
                # very short bodies such as "[]", so the HTML WAF heuristic
                # must not be applied to them.
                return resp.text
            if not _is_waf_challenge(resp.text):
                return resp.text
            log.debug(
                "Goodreads WAF on %s (status=%d, len=%d)",
                url,
                resp.status_code,
                len(resp.text),
            )
        except Exception as e:
            log.debug("Goodreads: request failed for %s: %s", url, e)
        return None

    def _ensure_browser(self):
        if self._page is not None:
            return
        # _browser_failed only latches for this attempt: a transient launch
        # failure must not disable the WAF rescue for the process lifetime.
        self._browser_failed = False
        try:
            from playwright.sync_api import sync_playwright
            self._playwright = sync_playwright().start()
            self._browser = self._playwright.chromium.launch_persistent_context(
                user_data_dir=self._user_data_dir,
                headless=True,
                viewport={"width": 1280, "height": 800},
                locale="en-US",
                timezone_id="America/New_York",
                args=[
                    "--disable-blink-features=AutomationControlled",
                    "--disable-automation",
                    "--no-sandbox",
                    "--disable-dev-shm-usage",
                ],
            )
            self._page = self._browser.new_page()
            self._page.add_init_script("""
                Object.defineProperty(navigator, 'webdriver', { get: () => false });
                window.chrome = { runtime: { } };
                Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] });
                Object.defineProperty(navigator, 'plugins', { get: () => [1, 2, 3, 4, 5] });
                const origQuery = window.navigator.permissions.query.bind(window.navigator.permissions);
                window.navigator.permissions.query = (p) => (
                    p.name === 'notifications'
                        ? Promise.resolve({ state: 'denied' })
                        : origQuery(p)
                );
            """)
        except Exception as e:
            log.warning("Goodreads Playwright browser unavailable: %s", e)
            self._browser_failed = True

    def _refresh_waf_token(self) -> bool:
        self._ensure_browser()
        if self._page is None:
            log.warning("Goodreads: cannot refresh WAF token, browser unavailable")
            return False
        try:
            self._page.goto(
                GoodReads.SEARCH_URL + "warmup", wait_until="load", timeout=30000
            )
            time.sleep(3)
        except Exception:
            pass
        try:
            cookies = self._page.context.cookies()
            self._save_cookies(cookies)
            self._make_scraper()
            return True
        except Exception:
            return False

    def fetch_json(self, url: str, params: Optional[dict] = None):
        """Fetch a JSON endpoint, returning the decoded payload or None.

        Only a list payload is considered a usable answer for the endpoints
        used here; anything else (error objects, WAF interstitials) triggers
        the normal WAF-escalation retry ladder.
        """

        def _attempt():
            text = self._try_cloudscraper(url, params, json_response=True)
            if text is None:
                return None
            try:
                payload = json.loads(text)
            except ValueError:
                log.debug("Goodreads: non-JSON response from %s", url)
                return None
            if not isinstance(payload, list):
                log.debug(
                    "Goodreads: unexpected JSON payload from %s: %.120s", url, text
                )
                return None
            return payload

        payload = _attempt()
        if payload is not None:
            return payload
        with self._pw_lock:
            payload = _attempt()
            if payload is not None:
                return payload
            self._refresh_waf_token()
            return _attempt()

    def fetch(self, url: str, params: Optional[dict] = None) -> str:
        text = self._try_cloudscraper(url, params)
        if text is not None:
            return text
        with self._pw_lock:
            text = self._try_cloudscraper(url, params)
            if text is not None:
                return text
            self._refresh_waf_token()
            text = self._try_cloudscraper(url, params)
            if text is not None:
                return text
            full_url = f"{url}?{urlencode(params)}" if params else url
            if self._page:
                try:
                    self._page.goto(full_url, wait_until="load", timeout=30000)
                    time.sleep(5)
                except Exception:
                    pass
                return self._page.content()
            log.warning("Goodreads: all fetch paths exhausted for %s", url)
            return ""

    def fetch_soup(self, url: str, params: Optional[dict] = None) -> Optional[BeautifulSoup]:
        text = self.fetch(url, params)
        if not text:
            return None
        return BeautifulSoup(text, "html.parser")

    def close(self):
        with self._pw_lock:
            if self._browser:
                try:
                    self._browser.close()
                except Exception:
                    pass
            if self._playwright:
                try:
                    self._playwright.stop()
                except Exception:
                    pass
            self._browser = None
            self._page = None
            self._playwright = None


class GoodReads(Metadata):
    __name__ = "GoodReads"
    __id__ = "goodreads"
    DESCRIPTION = "GoodReads"
    META_URL = "https://www.goodreads.com/"
    BOOK_URL = "https://www.goodreads.com/book/show/"
    SEARCH_URL = "https://www.goodreads.com/search?q="
    AUTOCOMPLETE_URL = "https://www.goodreads.com/book/auto_complete"

    # Goodreads labels contributors with a role on the edge; only these should
    # be recorded as book authors.
    _AUTHOR_ROLES = {"author", "co-author", "coauthor", "aut"}

    def search(
        self, query: str, generic_cover: str = "", locale: str = "en"
    ) -> Optional[List[MetaRecord]]:
        val = list()
        if not self.active or not query:
            return val

        query = str(query)
        try:
            title_tokens = list(self.get_title_tokens(query, strip_joiners=False))
        except (TypeError, re.error):
            title_tokens = [query]
        # Tokens are passed as query params and URL-encoded by the HTTP client;
        # HTML-escaping here would corrupt titles containing '&'.
        try:
            search_term = (
                " ".join(str(t) for t in title_tokens) if title_tokens else query
            )
        except TypeError:
            search_term = query
        search_term = re.sub(r"\s+", " ", search_term).strip()
        if not search_term:
            return val

        try:
            session = GoodreadsSession()
            results = session.fetch_json(
                GoodReads.AUTOCOMPLETE_URL,
                params={"format": "json", "q": search_term},
            )
        except Exception as e:
            log.warning("Goodreads: search request failed for %r: %s", search_term, e)
            return val

        if not isinstance(results, list) or not results:
            log.debug("Goodreads: no results for q=%s", search_term)
            return val

        # Keep the autocomplete payload around: it carries enough metadata to
        # build a usable record if the book detail pages cannot be scraped.
        candidates = []
        for result in results:
            if not isinstance(result, dict):
                continue
            book_id = str(result.get("bookId") or "").strip()
            if book_id.isascii() and book_id.isdigit():
                candidates.append((book_id, result))
        if not candidates:
            log.warning("Goodreads: no usable book IDs for q=%s", search_term)
            return val

        book_ids = []
        for book_id, _ in candidates:
            if book_id not in book_ids:
                book_ids.append(book_id)
        candidates = candidates[: len(book_ids[:3])]

        try:
            executor = ThreadPoolExecutor(max_workers=5)
        except Exception as e:
            log.warning("Goodreads: cannot start worker pool: %s", e)
            executor = None
        if executor is not None:
            try:
                with executor:
                    for book_id in book_ids[:3]:
                        try:
                            fut = executor.submit(
                                GoodReads._parse_url,
                                GoodReads.BOOK_URL + book_id,
                                generic_cover,
                            )
                        except Exception as e:
                            log.warning("Goodreads: cannot queue %s: %s", book_id, e)
                            continue
                        try:
                            record = fut.result(timeout=60)
                        except Exception as e:
                            log.warning(
                                "Goodreads: failed to parse book details: %s", e
                            )
                            continue
                        if record is not None:
                            val.append(record)
            except Exception as e:
                log.warning(
                    "Goodreads: detail lookups failed for %r: %s", search_term, e
                )

        if not val:
            # Book detail pages are behind an AWS WAF that intermittently
            # rejects even valid sessions. Fall back to the autocomplete
            # payload so the user still gets selectable results.
            log.warning(
                "Goodreads: detail pages unavailable for %r, using search-result "
                "metadata only",
                search_term,
            )
            val = [
                GoodReads._record_from_autocomplete(book_id, payload, generic_cover)
                for book_id, payload in candidates
            ]

        return val

    @staticmethod
    def _record_from_autocomplete(
        book_id: str, result: dict, generic_cover: str = ""
    ) -> MetaRecord:
        """Build a MetaRecord from one autocomplete entry.

        Used as a degraded fallback when the book detail page cannot be
        fetched; every field here comes from the search payload.
        """
        author = result.get("author")
        authors = []
        if isinstance(author, dict):
            name = author.get("name")
            if isinstance(name, str) and name.strip():
                authors = [name.strip()]

        rating = 0
        average = result.get("avgRating")
        try:
            if average is not None and math.isfinite(float(average)):
                rating = round(float(average))
        except (TypeError, ValueError):
            rating = 0

        title = result.get("title") or result.get("bookTitleBare") or ""
        description = result.get("description")
        if isinstance(description, dict):
            description = description.get("html")

        return MetaRecord(
            id=book_id,
            title=str(title),
            authors=authors,
            url=GoodReads.BOOK_URL + book_id,
            source=MetaSourceInfo(
                id=GoodReads.__id__,
                description=GoodReads.DESCRIPTION,
                link=GoodReads.META_URL,
            ),
            cover=result.get("imageUrl") or generic_cover,
            description=description if isinstance(description, str) else "",
            rating=rating,
            identifiers={"goodreads": book_id},
        )

    @staticmethod
    def _parse_url(url: str, generic_cover: str = "") -> Optional[MetaRecord]:
        session = GoodreadsSession()
        soup = session.fetch_soup(url)
        if not soup:
            log.warning("Goodreads: empty page for %s", url)
            return None
        script = soup.find("script", {"id": "__NEXT_DATA__"})
        if not script or not script.text:
            log.warning("Goodreads: __NEXT_DATA__ missing in %s", url)
            return None
        try:
            props = json.loads(script.text)["props"]
            page_props = props["pageProps"]
            if not isinstance(page_props, dict):
                raise TypeError("pageProps is not an object")
        except (ValueError, KeyError, TypeError) as e:
            log.warning("Goodreads: unparseable __NEXT_DATA__ in %s: %s", url, e)
            return None

        metadata = page_props.get("apolloState") or {}
        if not isinstance(metadata, dict):
            log.warning("Goodreads: unexpected apolloState in %s", url)
            return None
        grouped_metadata = defaultdict(list)
        for value in metadata.values():
            if isinstance(value, dict):
                typename = value.get("__typename")
                if isinstance(typename, str):
                    grouped_metadata[typename].append(value)

        # Prefer the canonical book node; recommendations can inline other
        # Book entries earlier in the state, so fall back to title matching only
        # when the URL's own id is not present.
        book = None
        book_entries = [b for b in grouped_metadata["Book"] if "title" in b]
        wanted_id = url.rstrip("/").split("/")[-1].split(".")[0]
        for candidate in book_entries:
            if str(candidate.get("legacyId") or "") == wanted_id:
                book = candidate
                break
        if book is None and book_entries:
            book = book_entries[0]
        if not book:
            log.warning("Goodreads: no Book entry in %s", url)
            return None

        details = book.get("details")
        if not isinstance(details, dict):
            details = {}
        legacy_id = book.get("legacyId")
        book_id = legacy_id if legacy_id else wanted_id
        book_id = str(book_id)

        authors = []
        edges = [book.get("primaryContributorEdge")]
        secondary = book.get("secondaryContributorEdges")
        if isinstance(secondary, list):
            edges.extend(secondary)
        for edge in edges:
            if not isinstance(edge, dict):
                continue
            # The role lives on the edge, not on the contributor node; skip
            # illustrators/translators/editors unless nothing else is left.
            role = str(edge.get("role") or "").strip().lower()
            node_ref = edge.get("node")
            if not isinstance(node_ref, dict):
                continue
            node = metadata.get(node_ref.get("__ref"))
            if not isinstance(node, dict):
                continue
            name = node.get("name")
            if not isinstance(name, str):
                continue
            name = re.sub(r"\s{2,}", " ", name).strip()
            if not name or name in authors:
                continue
            if role and role not in GoodReads._AUTHOR_ROLES:
                continue
            authors.append(name)

        series = None
        series_index = None
        book_series = book.get("bookSeries")
        if isinstance(book_series, list) and book_series:
            first_series = book_series[0]
            if isinstance(first_series, dict):
                series_ref = first_series.get("series")
                if isinstance(series_ref, dict):
                    series_node = metadata.get(series_ref.get("__ref"))
                    if isinstance(series_node, dict):
                        series_title = series_node.get("title")
                        if isinstance(series_title, str):
                            series = series_title
                position = str(first_series.get("userPosition") or "").strip()
                # Guard against int() rejecting absurdly long digit strings.
                if position.isascii() and position.isdigit() and len(position) <= 4:
                    series_index = int(position)

        published = None
        publication_time = details.get("publicationTime")
        if isinstance(publication_time, (int, float)) and publication_time:
            try:
                published = dt.datetime.fromtimestamp(
                    publication_time / 1000, dt.timezone.utc
                ).strftime("%Y-%m-%d")
            except (ValueError, OSError, OverflowError):
                published = None

        rating = 0
        works = grouped_metadata.get("Work") or []
        if works:
            stats = works[0].get("stats")
            average = stats.get("averageRating") if isinstance(stats, dict) else None
            if isinstance(average, (int, float)):
                try:
                    if math.isfinite(average):
                        rating = round(average)
                except (TypeError, ValueError, OverflowError):
                    rating = 0

        # calibre-web expects ISO-639 codes here (editbooks uses
        # get_valid_language_codes_from_code), not language names.
        languages = []
        language = details.get("language")
        if isinstance(language, dict):
            code = _language_code_from_name(language.get("name"))
            if code:
                languages = [code]

        tags = []
        for entry in book.get("bookGenres") or []:
            if not isinstance(entry, dict):
                continue
            genre = entry.get("genre")
            if isinstance(genre, dict):
                name = genre.get("name")
                if isinstance(name, str) and name not in tags:
                    tags.append(name)

        identifiers = {
            "goodreads": book_id,
            "asin": details.get("asin"),
            "isbn": details.get("isbn"),
            "isbn13": details.get("isbn13"),
        }

        title = book.get("title")
        if not isinstance(title, str) or not title.strip():
            log.warning("Goodreads: book without usable title in %s", url)
            return None

        description = book.get('description({"stripped":true})')
        publisher = details.get("publisher")

        return MetaRecord(
            id=book_id,
            title=title,
            authors=authors,
            url=url,
            source=MetaSourceInfo(
                id=GoodReads.__id__,
                description=GoodReads.DESCRIPTION,
                link=GoodReads.META_URL,
            ),
            cover=book.get("imageUrl") or generic_cover,
            description=description if isinstance(description, str) else "",
            series=series,
            series_index=series_index,
            identifiers={k: v for k, v in identifiers.items() if v},
            publisher=publisher if isinstance(publisher, str) else None,
            publishedDate=published,
            rating=rating,
            languages=languages,
            tags=tags,
        )
