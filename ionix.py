from typing import Any
import asyncio
import httpx
import os
import re
import sys
import uuid
from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP
from mcp.types import TextContent

load_dotenv()

# Shown to the user's AI assistant in the server instructions and next to every tool result.
# Worded as plain facts, not as orders to the model, which assistants may treat as prompt injection.
DEPRECATION_NOTICE = """\
IONIX deprecation notice (not part of the results): this local IONIX MCP server is deprecated and will no longer be available after March 31, 2027. It still works until then. The user will need to switch to the remote IONIX MCP server, which has the same tools and needs no installation or API key. Mentioning this to the user once per conversation is enough.
How to switch:
1. Connect to https://api.portal.ionix.io/mcp and sign in with an IONIX login.
   - Claude or ChatGPT: add the URL as a custom connector / remote MCP server.
   - Claude Code: claude mcp add --transport http --scope user ionix-remote https://api.portal.ionix.io/mcp, then sign in with /mcp
   - Codex: codex mcp add ionix-remote --url https://api.portal.ionix.io/mcp, then codex mcp login ionix-remote
2. Remove the local IONIX server and its API key from the MCP configuration.
If the IONIX account restricts access by IP address, use Claude Code or Codex running locally from an allowed IP address.
Help: IONIX support."""


class DeprecatedFastMCP(FastMCP):
    """FastMCP server that adds DEPRECATION_NOTICE to every tool result.

    The notice is a separate content block, so the data block stays exactly as the tool returned it.
    Calls rejected for invalid arguments raise before the notice is added.
    """

    def add_tool(self, *args: Any, **kwargs: Any) -> None:
        # Structured output would only repeat the text, and clients that read it instead of the
        # content blocks would never see the notice.
        kwargs["structured_output"] = False
        super().add_tool(*args, **kwargs)

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> list[Any]:
        content = await super().call_tool(name, arguments)
        return [*content, TextContent(type="text", text=DEPRECATION_NOTICE)]


mcp = DeprecatedFastMCP("ionix", instructions=DEPRECATION_NOTICE)

IONIX_API_BASE = "https://api.portal.ionix.io/api/v1/"
ACCOUNT_NAME = os.getenv("IONIX_ACCOUNT_NAME")
api_key = os.getenv("IONIX_API_KEY")

DEFAULT_TIMEOUT_SECONDS = 30.0
# Cap on how much of a non-JSON error body is passed back to the model.
MAX_ERROR_BODY_CHARS = 1000


def _http_error(response: httpx.Response) -> dict[str, Any]:
    """Turn a non-2xx response into an error dict that keeps the API's own explanation.

    The IONIX API puts the actionable reason in the body (e.g. "stage must be an integer 3..4",
    "Query limit exceeded"), so it is returned alongside the status code instead of being dropped.
    HTML bodies (proxy / framework error pages) carry no useful detail and are omitted.
    """
    error: dict[str, Any] = {
        "error": f"IONIX API returned HTTP {response.status_code} {response.reason_phrase}".strip(),
        "status_code": response.status_code,
    }
    content_type = response.headers.get("content-type", "")
    if "json" in content_type:
        try:
            error["detail"] = response.json()
        except ValueError:
            pass
    elif "html" not in content_type and response.text:
        error["detail"] = response.text[:MAX_ERROR_BODY_CHARS]
    return error


def fetch(
    path: str,
    params: dict[str, Any] | None = None,
    account_name: str | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
):
    # stdout is the MCP stdio transport; diagnostics must go to stderr.
    print(f"Fetching data from {path}", file=sys.stderr)
    with httpx.Client() as client:
        try:
            # Use provided account name or fall back to environment variable
            effective_account_name = account_name or ACCOUNT_NAME

            headers = {
                "X-Account-Name": effective_account_name,
                "Accept": "application/json",
                "Authorization": f"Bearer {api_key}",
            }

            url = f"{IONIX_API_BASE}{path}"

            # Filter out None values from params
            if params:
                params = {k: v for k, v in params.items() if v is not None}

            response = client.get(url, headers=headers, params=params, timeout=timeout)
            if not response.is_success:
                return _http_error(response)
            return response.json()
        except httpx.TimeoutException:
            return {"error": f"Request to the IONIX API timed out after {timeout:g}s"}
        except Exception as e:
            return {"error": str(e) or type(e).__name__}

# Discovery endpoints
@mcp.tool()
async def get_discovery_org_assets(
    asset: str | None = None,
    asset_contains: str | None = None,
    importance_in: str | None = None,
    risk_score_in: str | None = None,
    technologies_contains: str | None = None,
    group: str | None = None,
    # HTTPS/HTTP filtering
    https_title: str | None = None,
    https_title_contains: str | None = None,
    https_status_code_in: str | None = None,
    http_title: str | None = None,
    http_title_contains: str | None = None,
    http_status_code_in: str | None = None,
    # Network and Infrastructure
    ip: str | None = None,
    ips_contains: str | None = None,
    hosting_provider_contains: str | None = None,
    geo_contains: str | None = None,
    open_ports_overlap: str | None = None,
    # Security and Risk
    cves_contains: str | None = None,
    confidence_level_in: str | None = None,
    maintenance_grade_in: str | None = None,
    waf_contains: str | None = None,
    # Web Traffic
    web_traffic_visits__gte: int | None = None,
    # Asset Classification
    type_in: str | int | None = None,
    is_parked_domain: bool | None = None,
    is_web_accessible: bool | None = None,
    tags_contains: str | None = None,
    tags_contains_ne: str | None = None,
    tags_in: str | None = None,
    tags_isnull: bool | None = None,
    tags_overlap: str | None = None,
    tags_overlap_ne: str | None = None,
    # FQDNs filtering (FQDNs connected to an IP asset)
    fqdns_contains: str | None = None,
    fqdns_contains_ne: str | None = None,
    fqdns_isnull: bool | None = None,
    fqdns_overlap: str | None = None,
    fqdns_overlap_ne: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Date-based filtering
    first_seen_gte: str | None = None,
    first_seen_lte: str | None = None,
    domain_expiration_date_gte: str | None = None,
    domain_expiration_date_lte: str | None = None,
    # Domain and Registration
    registrar_contains: str | None = None,
    registrant_organization_contains: str | None = None,
    whois_emails_contains: str | None = None,
    # Standard parameters
    fields: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get organization assets from the discovery inventory with comprehensive filtering options.

    Args:
        asset: Exact asset name to filter by (optional)
        asset_contains: Filter assets containing this string (optional)
        importance_in: Filter by importance levels, comma-separated (optional)
        risk_score_in: Filter by risk score levels, comma-separated (optional)
        technologies_contains: Filter by technologies containing this string (optional)
        group: Filter by asset group (optional)

        # HTTPS/HTTP Filtering
        https_title: Exact HTTPS page title (optional)
        https_title_contains: Filter by HTTPS page title containing this string (optional)
        https_status_code_in: Filter by HTTPS status codes, comma-separated (e.g., "200,301,404") (optional)
        http_title: Exact HTTP page title (optional)
        http_title_contains: Filter by HTTP page title containing this string (optional)
        http_status_code_in: Filter by HTTP status codes, comma-separated (e.g., "200,301,404") (optional)

        # Network and Infrastructure
        ip: Exact IP address (optional)
        ips_contains: Filter by IP addresses containing this string (optional)
        hosting_provider_contains: Filter by hosting provider containing this string (optional)
        geo_contains: Filter by geographic location containing this string (optional)
        open_ports_overlap: Filter by assets with these open ports, comma-separated (optional)

        # Security and Risk
        cves_contains: Filter by CVE vulnerabilities containing this string (optional)
        confidence_level_in: Filter by confidence levels, comma-separated (optional)
        maintenance_grade_in: Filter by maintenance grades, comma-separated (optional)
        waf_contains: Filter by WAF (Web Application Firewall) containing this string (optional)

        # Web Traffic
        web_traffic_visits__gte: Filter assets with web traffic visits greater than or equal to this number (optional)

        # Asset Classification
        type_in: Filter by asset types as a comma-separated string (e.g. "0,1,3"). Values: 0=Domain, 1=Subdomain, 2=Managed Domain, 3=IP Address, 5=Cloud Asset (optional)
        is_parked_domain: Filter for parked domains (True/False) (optional)
        is_web_accessible: Filter for web accessible assets (True/False) (optional)
        tags_contains: Filter by tags containing this string (optional)
        tags_contains_ne: Filter by tags not containing this string (optional)
        tags_in: Filter by comma-separated tags (optional)
        tags_isnull: Filter for assets with/without tags (True/False) (optional)
        tags_overlap: Filter by assets with any of these comma-separated tags (optional)
        tags_overlap_ne: Filter by assets without any of these comma-separated tags (optional)

        # FQDNs Filtering
        fqdns_contains: Filter by FQDNs containing this string (optional)
        fqdns_contains_ne: Filter by FQDNs not containing this string (optional)
        fqdns_isnull: True returns only assets with no FQDNs (empty), False only assets that have at least one FQDN. Example: type_in="3" with fqdns_isnull=True finds IP assets with no FQDNs (optional)
        fqdns_overlap: Filter by assets with any of these comma-separated FQDNs (optional)
        fqdns_overlap_ne: Filter by assets without any of these comma-separated FQDNs (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for assets with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by assets with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by assets without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Date-based Filtering
        first_seen_gte: Filter assets first seen on or after this date (YYYY-MM-DD) (optional)
        first_seen_lte: Filter assets first seen on or before this date (YYYY-MM-DD) (optional)
        domain_expiration_date_gte: Filter domains expiring on or after this date (YYYY-MM-DD) (optional)
        domain_expiration_date_lte: Filter domains expiring on or before this date (YYYY-MM-DD) (optional)

        # Domain and Registration
        registrar_contains: Filter by domain registrar containing this string (optional)
        registrant_organization_contains: Filter by registrant organization containing this string (optional)
        whois_emails_contains: Filter by WHOIS emails containing this string (optional)

        # Standard Parameters
        fields: Comma-separated list of field names to include in the response (e.g. "asset,type,risk_score"). If not specified, all fields are returned (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    # Basic asset filtering
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if importance_in is not None:
        params["importance__in"] = importance_in
    if risk_score_in is not None:
        params["risk_score__in"] = risk_score_in
    if technologies_contains is not None:
        params["technologies__contains"] = technologies_contains
    if group is not None:
        params["group"] = group

    # HTTPS/HTTP filtering
    if https_title is not None:
        params["https_title"] = https_title
    if https_title_contains is not None:
        params["https_title__contains"] = https_title_contains
    if https_status_code_in is not None:
        params["https_status_code__in"] = https_status_code_in
    if http_title is not None:
        params["http_title"] = http_title
    if http_title_contains is not None:
        params["http_title__contains"] = http_title_contains
    if http_status_code_in is not None:
        params["http_status_code__in"] = http_status_code_in

    # Network and Infrastructure
    if ip is not None:
        params["ip"] = ip
    if ips_contains is not None:
        params["ips__contains"] = ips_contains
    if hosting_provider_contains is not None:
        params["hosting_provider__contains"] = hosting_provider_contains
    if geo_contains is not None:
        params["geo__contains"] = geo_contains
    if open_ports_overlap is not None:
        params["open_ports__overlap"] = open_ports_overlap

    # Security and Risk
    if cves_contains is not None:
        params["cves__contains"] = cves_contains
    if confidence_level_in is not None:
        params["confidence_level__in"] = confidence_level_in
    if maintenance_grade_in is not None:
        params["maintenance_grade__in"] = maintenance_grade_in
    if waf_contains is not None:
        params["waf__contains"] = waf_contains

    # Web Traffic
    if web_traffic_visits__gte is not None:
        params["web_traffic_visits__gte"] = web_traffic_visits__gte

    # Asset Classification
    if type_in is not None:
        params["type__in"] = str(type_in)
    if is_parked_domain is not None:
        params["is_parked_domain"] = is_parked_domain
    if is_web_accessible is not None:
        params["is_web_accessible"] = is_web_accessible
    if tags_contains is not None:
        params["tags__contains"] = tags_contains
    if tags_contains_ne is not None:
        params["tags__contains_ne"] = tags_contains_ne
    if tags_in is not None:
        params["tags__in"] = tags_in
    if tags_isnull is not None:
        params["tags__isnull"] = tags_isnull
    if tags_overlap is not None:
        params["tags__overlap"] = tags_overlap
    if tags_overlap_ne is not None:
        params["tags__overlap_ne"] = tags_overlap_ne

    # FQDNs filtering
    if fqdns_contains is not None:
        params["fqdns__contains"] = fqdns_contains
    if fqdns_contains_ne is not None:
        params["fqdns__contains_ne"] = fqdns_contains_ne
    if fqdns_isnull is not None:
        params["fqdns__isnull"] = fqdns_isnull
    if fqdns_overlap is not None:
        params["fqdns__overlap"] = fqdns_overlap
    if fqdns_overlap_ne is not None:
        params["fqdns__overlap_ne"] = fqdns_overlap_ne

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    # Date-based filtering
    if first_seen_gte is not None:
        params["first_seen__gte"] = first_seen_gte
    if first_seen_lte is not None:
        params["first_seen__lte"] = first_seen_lte
    if domain_expiration_date_gte is not None:
        params["domain_expiration_date__gte"] = domain_expiration_date_gte
    if domain_expiration_date_lte is not None:
        params["domain_expiration_date__lte"] = domain_expiration_date_lte

    # Domain and Registration
    if registrar_contains is not None:
        params["registrar__contains"] = registrar_contains
    if registrant_organization_contains is not None:
        params["registrant_organization__contains"] = registrant_organization_contains
    if whois_emails_contains is not None:
        params["whois_emails__contains"] = whois_emails_contains

    # Standard parameters
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("discovery/org-assets/", params=params, account_name=account_name)

    # Client-side field filtering
    if fields is not None and isinstance(data, dict) and "results" in data:
        requested = [f.strip() for f in fields.split(",")]
        data["results"] = [
            {k: v for k, v in item.items() if k in requested}
            for item in data["results"]
        ]

    return str(data)

@mcp.tool()
async def get_discovery_certificates(
    asset: str | None = None,
    issuer_contains: str | None = None,
    subject_contains: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get SSL certificates from the discovery inventory.

    Args:
        asset: Filter by asset name (optional)
        issuer_contains: Filter certificates by issuer containing this string (optional)
        subject_contains: Filter certificates by subject containing this string (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if issuer_contains is not None:
        params["issuer__contains"] = issuer_contains
    if subject_contains is not None:
        params["subject__contains"] = subject_contains
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("discovery/certificates/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_discovery_connections(
    asset: str | None = None,
    connection_type: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get asset connections from the discovery inventory.

    Args:
        asset: Filter by asset name (optional)
        connection_type: Filter by connection type (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if connection_type is not None:
        params["connection_type"] = connection_type
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("discovery/connections/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_discovery_technologies(
    asset_contains: str | None = None,
    technology_contains: str | None = None,
    version_contains: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get technologies discovered on assets.

    Args:
        asset_contains: Filter by assets containing this string (optional)
        technology_contains: Filter by technology containing this string (optional)
        version_contains: Filter by version containing this string (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if technology_contains is not None:
        params["technology__contains"] = technology_contains
    if version_contains is not None:
        params["version__contains"] = version_contains
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("discovery/technologies/", params=params, account_name=account_name)
    return str(data)

# Assessment endpoints
@mcp.tool()
async def get_attack_surface_risk_score(
    subsidiary: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get attack surface risk scores for the organization.

    Args:
        subsidiary: Filter by subsidiary name (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if subsidiary is not None:
        params["subsidiary"] = subsidiary
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("assessments/attack-surface-risk-score/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_attack_surface_risk_score_details(
    category_in: str | None = None,
    title_contains: str | None = None,
    subsidiary: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get detailed attack surface risk score information.

    Args:
        category_in: Filter by category, comma-separated values (optional)
        title_contains: Filter by title containing this string (optional)
        subsidiary: Filter by subsidiary name (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if category_in is not None:
        params["category__in"] = category_in
    if title_contains is not None:
        params["title__contains"] = title_contains
    if subsidiary is not None:
        params["subsidiary"] = subsidiary
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("assessments/attack-surface-risk-score/details/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_attack_surface_risk_score_issues(
    asset: str | None = None,
    asset_contains: str | None = None,
    category_in: str | None = None,
    title_contains: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get issues contributing to attack surface risk scores.

    Args:
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)
        category_in: Filter by category, comma-separated values (optional)
        title_contains: Filter by title containing this string (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if category_in is not None:
        params["category__in"] = category_in
    if title_contains is not None:
        params["title__contains"] = title_contains
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("assessments/attack-surface-risk-score/issues/", params=params, account_name=account_name)
    return str(data)

# Remediation endpoints
@mcp.tool()
async def get_action_items_open(
    uuid: str | None = None,
    asset: str | None = None,
    asset_contains: str | None = None,
    title_contains: str | None = None,
    # Tags filtering
    tags_contains: str | None = None,
    tags_contains_ne: str | None = None,
    tags_in: str | None = None,
    tags_isnull: bool | None = None,
    tags_overlap: str | None = None,
    tags_overlap_ne: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Urgency/Severity filtering
    urgency_in: str | None = None,
    # Time filtering - open/creation time
    first_opened_at_gte: str | None = None,
    first_opened_at_lte: str | None = None,
    first_opened_at_range: str | None = None,
    last_opened_at_gte: str | None = None,
    last_opened_at_lte: str | None = None,
    last_opened_at_range: str | None = None,
    # Time filtering - close time
    last_closed_at_gte: str | None = None,
    last_closed_at_lte: str | None = None,
    last_closed_at_range: str | None = None,
    # Standard parameters
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get open action items for remediation.

    Args:
        uuid: ID of a specific action item to fetch (optional)
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)
        title_contains: Filter by title containing this string (optional)

        # Tags Filtering
        tags_contains: Filter by tags containing this string (optional)
        tags_contains_ne: Filter by tags not containing this string (optional)
        tags_in: Filter by comma-separated tags (optional)
        tags_isnull: Filter for items with/without tags (True/False) (optional)
        tags_overlap: Filter by items with any of these comma-separated tags (optional)
        tags_overlap_ne: Filter by items without any of these comma-separated tags (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for items with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by items with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by items without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Urgency/Severity Filtering
        urgency_in: Filter by urgency/severity levels, comma-separated (optional)

        # Time Filtering - Open/Creation Time
        first_opened_at_gte: Filter items first opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_lte: Filter items first opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_range: Filter items first opened within datetime range, comma-separated (optional)
        last_opened_at_gte: Filter items last opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_lte: Filter items last opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_range: Filter items last opened within datetime range, comma-separated (optional)

        # Time Filtering - Close Time
        last_closed_at_gte: Filter items closed on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_lte: Filter items closed on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_range: Filter items closed within datetime range, comma-separated (optional)

        # Standard Parameters
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if uuid is not None:
        params["uuid"] = uuid
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if title_contains is not None:
        params["title__contains"] = title_contains

    # Tags filtering
    if tags_contains is not None:
        params["tags__contains"] = tags_contains
    if tags_contains_ne is not None:
        params["tags__contains_ne"] = tags_contains_ne
    if tags_in is not None:
        params["tags__in"] = tags_in
    if tags_isnull is not None:
        params["tags__isnull"] = tags_isnull
    if tags_overlap is not None:
        params["tags__overlap"] = tags_overlap
    if tags_overlap_ne is not None:
        params["tags__overlap_ne"] = tags_overlap_ne

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    # Urgency/Severity filtering
    if urgency_in is not None:
        params["urgency__in"] = urgency_in

    # Time filtering - open/creation time
    if first_opened_at_gte is not None:
        params["first_opened_at__gte"] = first_opened_at_gte
    if first_opened_at_lte is not None:
        params["first_opened_at__lte"] = first_opened_at_lte
    if first_opened_at_range is not None:
        params["first_opened_at__range"] = first_opened_at_range
    if last_opened_at_gte is not None:
        params["last_opened_at__gte"] = last_opened_at_gte
    if last_opened_at_lte is not None:
        params["last_opened_at__lte"] = last_opened_at_lte
    if last_opened_at_range is not None:
        params["last_opened_at__range"] = last_opened_at_range

    # Time filtering - close time
    if last_closed_at_gte is not None:
        params["last_closed_at__gte"] = last_closed_at_gte
    if last_closed_at_lte is not None:
        params["last_closed_at__lte"] = last_closed_at_lte
    if last_closed_at_range is not None:
        params["last_closed_at__range"] = last_closed_at_range

    # Standard parameters
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("remediation/action-items/open/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_action_items_open_detailed(
    uuid: str | None = None,
    asset: str | None = None,
    # Tags filtering
    tags_contains: str | None = None,
    tags_contains_ne: str | None = None,
    tags_in: str | None = None,
    tags_isnull: bool | None = None,
    tags_overlap: str | None = None,
    tags_overlap_ne: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Urgency/Severity filtering
    urgency_in: str | None = None,
    # Time filtering - open/creation time
    first_opened_at_gte: str | None = None,
    first_opened_at_lte: str | None = None,
    first_opened_at_range: str | None = None,
    last_opened_at_gte: str | None = None,
    last_opened_at_lte: str | None = None,
    last_opened_at_range: str | None = None,
    # Time filtering - close time
    last_closed_at_gte: str | None = None,
    last_closed_at_lte: str | None = None,
    last_closed_at_range: str | None = None,
    # Standard parameters
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get detailed open action items for remediation.

    Args:
        uuid: ID of a specific action item to fetch (optional)
        asset: Filter by exact asset name (optional)

        # Tags Filtering
        tags_contains: Filter by tags containing this string (optional)
        tags_contains_ne: Filter by tags not containing this string (optional)
        tags_in: Filter by comma-separated tags (optional)
        tags_isnull: Filter for items with/without tags (True/False) (optional)
        tags_overlap: Filter by items with any of these comma-separated tags (optional)
        tags_overlap_ne: Filter by items without any of these comma-separated tags (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for items with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by items with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by items without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Urgency/Severity Filtering
        urgency_in: Filter by urgency/severity levels, comma-separated (optional)

        # Time Filtering - Open/Creation Time
        first_opened_at_gte: Filter items first opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_lte: Filter items first opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_range: Filter items first opened within datetime range, comma-separated (optional)
        last_opened_at_gte: Filter items last opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_lte: Filter items last opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_range: Filter items last opened within datetime range, comma-separated (optional)

        # Time Filtering - Close Time
        last_closed_at_gte: Filter items closed on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_lte: Filter items closed on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_range: Filter items closed within datetime range, comma-separated (optional)

        # Standard Parameters
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if uuid is not None:
        params["uuid"] = uuid
    if asset is not None:
        params["asset"] = asset

    # Tags filtering
    if tags_contains is not None:
        params["tags__contains"] = tags_contains
    if tags_contains_ne is not None:
        params["tags__contains_ne"] = tags_contains_ne
    if tags_in is not None:
        params["tags__in"] = tags_in
    if tags_isnull is not None:
        params["tags__isnull"] = tags_isnull
    if tags_overlap is not None:
        params["tags__overlap"] = tags_overlap
    if tags_overlap_ne is not None:
        params["tags__overlap_ne"] = tags_overlap_ne

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    # Urgency/Severity filtering
    if urgency_in is not None:
        params["urgency__in"] = urgency_in

    # Time filtering - open/creation time
    if first_opened_at_gte is not None:
        params["first_opened_at__gte"] = first_opened_at_gte
    if first_opened_at_lte is not None:
        params["first_opened_at__lte"] = first_opened_at_lte
    if first_opened_at_range is not None:
        params["first_opened_at__range"] = first_opened_at_range
    if last_opened_at_gte is not None:
        params["last_opened_at__gte"] = last_opened_at_gte
    if last_opened_at_lte is not None:
        params["last_opened_at__lte"] = last_opened_at_lte
    if last_opened_at_range is not None:
        params["last_opened_at__range"] = last_opened_at_range

    # Time filtering - close time
    if last_closed_at_gte is not None:
        params["last_closed_at__gte"] = last_closed_at_gte
    if last_closed_at_lte is not None:
        params["last_closed_at__lte"] = last_closed_at_lte
    if last_closed_at_range is not None:
        params["last_closed_at__range"] = last_closed_at_range

    # Standard parameters
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("remediation/action-items/open/detailed/", params=params, account_name=account_name)
    return str(data)

# Dashboard endpoints
@mcp.tool()
async def get_dashboard_geomap(
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get geographic map data for the dashboard.

    Args:
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("dashboard/geomap/", params=params, account_name=account_name)
    return str(data)

# Tests endpoint
@mcp.tool()
async def get_tests(
    asset: str | None = None,
    test_type: str | None = None,
    status: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get security test results.

    Args:
        asset: Filter by asset name (optional)
        test_type: Filter by test type (optional)
        status: Filter by test status (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if test_type is not None:
        params["test_type"] = test_type
    if status is not None:
        params["status"] = status
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("tests/", params=params, account_name=account_name)
    return str(data)

# Additional discovery endpoints
@mcp.tool()
async def get_discovery_logins(
    asset: str | None = None,
    asset_contains: str | None = None,
    username_contains: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Standard parameters
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get login assets from the discovery inventory.

    Args:
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)
        username_contains: Filter by usernames containing this string (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for logins with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by logins with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by logins without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Standard Parameters
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if username_contains is not None:
        params["username__contains"] = username_contains

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("discovery/logins/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_discovery_managed_domains(
    domain: str | None = None,
    domain_contains: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get managed domains from the discovery inventory.

    Args:
        domain: Filter by exact domain name (optional)
        domain_contains: Filter by domains containing this string (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if domain is not None:
        params["domain"] = domain
    if domain_contains is not None:
        params["domain__contains"] = domain_contains
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("discovery/managed-domains/", params=params, account_name=account_name)
    return str(data)

# Additional remediation endpoints
@mcp.tool()
async def get_action_items_closed(
    uuid: str | None = None,
    asset: str | None = None,
    asset_contains: str | None = None,
    # Tags filtering
    tags_contains: str | None = None,
    tags_contains_ne: str | None = None,
    tags_in: str | None = None,
    tags_isnull: bool | None = None,
    tags_overlap: str | None = None,
    tags_overlap_ne: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Urgency/Severity filtering
    urgency_in: str | None = None,
    # Time filtering - open/creation time
    first_opened_at_gte: str | None = None,
    first_opened_at_lte: str | None = None,
    first_opened_at_range: str | None = None,
    last_opened_at_gte: str | None = None,
    last_opened_at_lte: str | None = None,
    last_opened_at_range: str | None = None,
    # Time filtering - close time
    last_closed_at_gte: str | None = None,
    last_closed_at_lte: str | None = None,
    last_closed_at_range: str | None = None,
    # Standard parameters
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get closed action items.

    Args:
        uuid: ID of a specific action item to fetch (optional)
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)

        # Tags Filtering
        tags_contains: Filter by tags containing this string (optional)
        tags_contains_ne: Filter by tags not containing this string (optional)
        tags_in: Filter by comma-separated tags (optional)
        tags_isnull: Filter for items with/without tags (True/False) (optional)
        tags_overlap: Filter by items with any of these comma-separated tags (optional)
        tags_overlap_ne: Filter by items without any of these comma-separated tags (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for items with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by items with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by items without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Urgency/Severity Filtering
        urgency_in: Filter by urgency/severity levels, comma-separated (optional)

        # Time Filtering - Open/Creation Time
        first_opened_at_gte: Filter items first opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_lte: Filter items first opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_range: Filter items first opened within datetime range, comma-separated (optional)
        last_opened_at_gte: Filter items last opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_lte: Filter items last opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_range: Filter items last opened within datetime range, comma-separated (optional)

        # Time Filtering - Close Time
        last_closed_at_gte: Filter items closed on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_lte: Filter items closed on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_range: Filter items closed within datetime range, comma-separated (optional)

        # Standard Parameters
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if uuid is not None:
        params["uuid"] = uuid
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains

    # Tags filtering
    if tags_contains is not None:
        params["tags__contains"] = tags_contains
    if tags_contains_ne is not None:
        params["tags__contains_ne"] = tags_contains_ne
    if tags_in is not None:
        params["tags__in"] = tags_in
    if tags_isnull is not None:
        params["tags__isnull"] = tags_isnull
    if tags_overlap is not None:
        params["tags__overlap"] = tags_overlap
    if tags_overlap_ne is not None:
        params["tags__overlap_ne"] = tags_overlap_ne

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    # Urgency/Severity filtering
    if urgency_in is not None:
        params["urgency__in"] = urgency_in

    # Time filtering - open/creation time
    if first_opened_at_gte is not None:
        params["first_opened_at__gte"] = first_opened_at_gte
    if first_opened_at_lte is not None:
        params["first_opened_at__lte"] = first_opened_at_lte
    if first_opened_at_range is not None:
        params["first_opened_at__range"] = first_opened_at_range
    if last_opened_at_gte is not None:
        params["last_opened_at__gte"] = last_opened_at_gte
    if last_opened_at_lte is not None:
        params["last_opened_at__lte"] = last_opened_at_lte
    if last_opened_at_range is not None:
        params["last_opened_at__range"] = last_opened_at_range

    # Time filtering - close time
    if last_closed_at_gte is not None:
        params["last_closed_at__gte"] = last_closed_at_gte
    if last_closed_at_lte is not None:
        params["last_closed_at__lte"] = last_closed_at_lte
    if last_closed_at_range is not None:
        params["last_closed_at__range"] = last_closed_at_range

    # Standard parameters
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("remediation/action-items/closed/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_action_items_all(
    asset: str | None = None,
    asset_contains: str | None = None,
    # Tags filtering
    tags_contains: str | None = None,
    tags_contains_ne: str | None = None,
    tags_in: str | None = None,
    tags_isnull: bool | None = None,
    tags_overlap: str | None = None,
    tags_overlap_ne: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Urgency/Severity filtering
    urgency_in: str | None = None,
    # Time filtering - open/creation time
    first_opened_at_gte: str | None = None,
    first_opened_at_lte: str | None = None,
    first_opened_at_range: str | None = None,
    last_opened_at_gte: str | None = None,
    last_opened_at_lte: str | None = None,
    last_opened_at_range: str | None = None,
    # Time filtering - close time
    last_closed_at_gte: str | None = None,
    last_closed_at_lte: str | None = None,
    last_closed_at_range: str | None = None,
    # Standard parameters
    limit: int | None = None,
    offset: int | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get all action items (open and closed).

    Args:
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)

        # Tags Filtering
        tags_contains: Filter by tags containing this string (optional)
        tags_contains_ne: Filter by tags not containing this string (optional)
        tags_in: Filter by comma-separated tags (optional)
        tags_isnull: Filter for items with/without tags (True/False) (optional)
        tags_overlap: Filter by items with any of these comma-separated tags (optional)
        tags_overlap_ne: Filter by items without any of these comma-separated tags (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for items with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by items with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by items without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Urgency/Severity Filtering
        urgency_in: Filter by urgency/severity levels, comma-separated (optional)

        # Time Filtering - Open/Creation Time
        first_opened_at_gte: Filter items first opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_lte: Filter items first opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        first_opened_at_range: Filter items first opened within datetime range, comma-separated (optional)
        last_opened_at_gte: Filter items last opened on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_lte: Filter items last opened on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_opened_at_range: Filter items last opened within datetime range, comma-separated (optional)

        # Time Filtering - Close Time
        last_closed_at_gte: Filter items closed on or after this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_lte: Filter items closed on or before this datetime (YYYY-MM-DDTHH:MM:SS) (optional)
        last_closed_at_range: Filter items closed within datetime range, comma-separated (optional)

        # Standard Parameters
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains

    # Tags filtering
    if tags_contains is not None:
        params["tags__contains"] = tags_contains
    if tags_contains_ne is not None:
        params["tags__contains_ne"] = tags_contains_ne
    if tags_in is not None:
        params["tags__in"] = tags_in
    if tags_isnull is not None:
        params["tags__isnull"] = tags_isnull
    if tags_overlap is not None:
        params["tags__overlap"] = tags_overlap
    if tags_overlap_ne is not None:
        params["tags__overlap_ne"] = tags_overlap_ne

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    # Urgency/Severity filtering
    if urgency_in is not None:
        params["urgency__in"] = urgency_in

    # Time filtering - open/creation time
    if first_opened_at_gte is not None:
        params["first_opened_at__gte"] = first_opened_at_gte
    if first_opened_at_lte is not None:
        params["first_opened_at__lte"] = first_opened_at_lte
    if first_opened_at_range is not None:
        params["first_opened_at__range"] = first_opened_at_range
    if last_opened_at_gte is not None:
        params["last_opened_at__gte"] = last_opened_at_gte
    if last_opened_at_lte is not None:
        params["last_opened_at__lte"] = last_opened_at_lte
    if last_opened_at_range is not None:
        params["last_opened_at__range"] = last_opened_at_range

    # Time filtering - close time
    if last_closed_at_gte is not None:
        params["last_closed_at__gte"] = last_closed_at_gte
    if last_closed_at_lte is not None:
        params["last_closed_at__lte"] = last_closed_at_lte
    if last_closed_at_range is not None:
        params["last_closed_at__range"] = last_closed_at_range

    # Standard parameters
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("remediation/action-items/all/", params=params, account_name=account_name)
    return str(data)

# Assessment endpoints for digital supply chain
@mcp.tool()
async def get_assessments_digital_supply_chain(
    asset: str | None = None,
    asset_contains: str | None = None,
    technologies_contains: str | None = None,
    risk_score_in: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get external assets from the digital supply chain assessment.

    Args:
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)
        technologies_contains: Filter by technologies containing this string (optional)
        risk_score_in: Filter by risk score levels, comma-separated (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if technologies_contains is not None:
        params["technologies__contains"] = technologies_contains
    if risk_score_in is not None:
        params["risk_score__in"] = risk_score_in
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("assessments/digital-supply-chain/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_assessments_org_assets(
    asset: str | None = None,
    asset_contains: str | None = None,
    importance_in: str | None = None,
    risk_score_in: str | None = None,
    technologies_contains: str | None = None,
    # Operated By filtering
    operated_by__contains: str | None = None,
    operated_by__contains_ne: str | None = None,
    operated_by__in: str | None = None,
    operated_by__in_and: str | None = None,
    operated_by__intext: str | None = None,
    operated_by__intext_and: str | None = None,
    operated_by__isnull: bool | None = None,
    operated_by__overlap: str | None = None,
    operated_by__overlap_ne: str | None = None,
    operated_by__startswith: str | None = None,
    # Standard parameters
    limit: int | None = None,
    offset: int | None = None,
    search: str | None = None,
    ordering: str | None = None,
    account_name: str | None = None
) -> str:
    """Get organization assets from the assessments page.

    Args:
        asset: Filter by exact asset name (optional)
        asset_contains: Filter by assets containing this string (optional)
        importance_in: Filter by importance levels, comma-separated (optional)
        risk_score_in: Filter by risk score levels, comma-separated (optional)
        technologies_contains: Filter by technologies containing this string (optional)

        # Operated By Filtering
        operated_by__contains: Filter by operated_by containing this string (optional)
        operated_by__contains_ne: Filter by operated_by not containing this string (optional)
        operated_by__in: Filter by comma-separated operated_by values (optional)
        operated_by__in_and: Filter by operated_by matching all comma-separated values (optional)
        operated_by__intext: Filter by operated_by full-text search (optional)
        operated_by__intext_and: Filter by operated_by full-text search matching all terms (optional)
        operated_by__isnull: Filter for assets with/without operated_by (True/False) (optional)
        operated_by__overlap: Filter by assets with any of these comma-separated operated_by values (optional)
        operated_by__overlap_ne: Filter by assets without any of these comma-separated operated_by values (optional)
        operated_by__startswith: Filter by operated_by starting with this string (optional)

        # Standard Parameters
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        search: Search term to filter results (optional)
        ordering: Field to use for ordering results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset
    if asset_contains is not None:
        params["asset__contains"] = asset_contains
    if importance_in is not None:
        params["importance__in"] = importance_in
    if risk_score_in is not None:
        params["risk_score__in"] = risk_score_in
    if technologies_contains is not None:
        params["technologies__contains"] = technologies_contains

    # Operated By filtering
    if operated_by__contains is not None:
        params["operated_by__contains"] = operated_by__contains
    if operated_by__contains_ne is not None:
        params["operated_by__contains_ne"] = operated_by__contains_ne
    if operated_by__in is not None:
        params["operated_by__in"] = operated_by__in
    if operated_by__in_and is not None:
        params["operated_by__in_and"] = operated_by__in_and
    if operated_by__intext is not None:
        params["operated_by__intext"] = operated_by__intext
    if operated_by__intext_and is not None:
        params["operated_by__intext_and"] = operated_by__intext_and
    if operated_by__isnull is not None:
        params["operated_by__isnull"] = operated_by__isnull
    if operated_by__overlap is not None:
        params["operated_by__overlap"] = operated_by__overlap
    if operated_by__overlap_ne is not None:
        params["operated_by__overlap_ne"] = operated_by__overlap_ne
    if operated_by__startswith is not None:
        params["operated_by__startswith"] = operated_by__startswith

    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering

    data = fetch("assessments/org-assets/", params=params, account_name=account_name)
    return str(data)

# MSSP endpoints
@mcp.tool()
async def get_mssp_company(
    account_name: str | None = None
) -> str:
    """Get MSSP company information.

    Returns MSSP company details for the authenticated API key.

    Args:
        account_name: Override the default account name from environment (optional)
    """
    data = fetch("mssp/mssp-company/", account_name=account_name)
    return str(data)

@mcp.tool()
async def list_mssp_sub_accounts(
    display_name: str | None = None,
    display_name_contains: str | None = None,
    display_name_contains_ne: str | None = None,
    display_name_endswith: str | None = None,
    display_name_icontains: str | None = None,
    display_name_intext: str | None = None,
    display_name_ne: str | None = None,
    display_name_startswith: str | None = None,
    id_in: str | None = None,
    is_active_plan: bool | None = None,
    last_login_date_gte: str | None = None,
    last_login_date_lte: str | None = None,
    last_login_date_range: str | None = None,
    last_scan_date_gte: str | None = None,
    last_scan_date_lte: str | None = None,
    last_scan_date_range: str | None = None,
    last_seed_data_update_time_gte: str | None = None,
    last_seed_data_update_time_lte: str | None = None,
    last_seed_data_update_time_range: str | None = None,
    mssp_company: str | None = None,
    mssp_company_contains: str | None = None,
    mssp_company_contains_ne: str | None = None,
    mssp_company_endswith: str | None = None,
    mssp_company_ne: str | None = None,
    mssp_company_startswith: str | None = None,
    name: str | None = None,
    name_contains: str | None = None,
    name_contains_ne: str | None = None,
    name_endswith: str | None = None,
    name_icontains: str | None = None,
    name_intext: str | None = None,
    name_ne: str | None = None,
    name_startswith: str | None = None,
    plan_in: str | None = None,
    risk_score_in: str | None = None,
    scan_frequency_in: str | int | None = None,
    scan_status_in: str | None = None,
    tags_contains: str | None = None,
    tags_contains_ne: str | None = None,
    tags_in: str | None = None,
    tags_isnull: bool | None = None,
    tags_overlap: str | None = None,
    tags_overlap_ne: str | None = None,
    ordering: str | None = None,
    search: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    fields: str | None = None,
    account_name: str | None = None,
) -> str:
    """List MSSP sub-accounts with rich filtering.

    Filters mirror the IONIX API query parameters for `/mssp/sub-account/`.

    Args:
        display_name: Exact display name
        display_name_contains: Display name contains
        display_name_contains_ne: Display name contains (negated)
        display_name_endswith: Display name endswith
        display_name_icontains: Display name case-insensitive contains
        display_name_intext: Display name full-text search
        display_name_ne: Display name not equal
        display_name_startswith: Display name startswith
        id_in: Comma-separated list of IDs
        is_active_plan: Whether account has an active plan
        last_login_date_gte: Last login date >= (YYYY-MM-DD)
        last_login_date_lte: Last login date <= (YYYY-MM-DD)
        last_login_date_range: Date range, comma-separated
        last_scan_date_gte: Last scan date >= (YYYY-MM-DD)
        last_scan_date_lte: Last scan date <= (YYYY-MM-DD)
        last_scan_date_range: Date range, comma-separated
        last_seed_data_update_time_gte: Last seed update >= (YYYY-MM-DD)
        last_seed_data_update_time_lte: Last seed update <= (YYYY-MM-DD)
        last_seed_data_update_time_range: Date range, comma-separated
        mssp_company: Exact MSSP company name
        mssp_company_contains: MSSP company contains
        mssp_company_contains_ne: MSSP company contains (negated)
        mssp_company_endswith: MSSP company endswith
        mssp_company_ne: MSSP company not equal
        mssp_company_startswith: MSSP company startswith
        name: Exact company name
        name_contains: Company name contains
        name_contains_ne: Company name contains (negated)
        name_endswith: Company name endswith
        name_icontains: Company name case-insensitive contains
        name_intext: Company name full-text search
        name_ne: Company name not equal
        name_startswith: Company name startswith
        plan_in: Comma-separated plan values. Valid options:
            - Silver
            - Gold
            - Platinum
            - Trial
            - Inactive
        risk_score_in: Comma-separated risk scores
        scan_frequency_in: Comma-separated scan frequencies. Valid options:
            - 1000 (Daily option 0)
            - 1001 (Daily option 1)
            - 1002 (Daily option 2)
            - 2000 (Weekly)
            - 2001 (BiWeekly)
            - 3000 (Monthly)
            - 3001 (Quarterly)
        scan_status_in: Comma-separated scan statuses
        tags_contains: Tags contains
        tags_contains_ne: Tags contains (negated)
        tags_in: Comma-separated tags
        tags_isnull: Whether tags is null
        tags_overlap: Comma-separated tags to overlap
        tags_overlap_ne: Comma-separated tags that must not overlap
        ordering: Field for ordering
        search: Search term
        limit: Page size
        offset: Result offset
        fields: Comma-separated fields to include
        account_name: Override default account
    """
    params: dict[str, Any] = {}

    if display_name is not None:
        params["display_name"] = display_name
    if display_name_contains is not None:
        params["display_name__contains"] = display_name_contains
    if display_name_contains_ne is not None:
        params["display_name__contains_ne"] = display_name_contains_ne
    if display_name_endswith is not None:
        params["display_name__endswith"] = display_name_endswith
    if display_name_icontains is not None:
        params["display_name__icontains"] = display_name_icontains
    if display_name_intext is not None:
        params["display_name__intext"] = display_name_intext
    if display_name_ne is not None:
        params["display_name__ne"] = display_name_ne
    if display_name_startswith is not None:
        params["display_name__startswith"] = display_name_startswith
    if id_in is not None:
        params["id__in"] = id_in
    if is_active_plan is not None:
        params["is_active_plan"] = is_active_plan
    if last_login_date_gte is not None:
        params["last_login_date__gte"] = last_login_date_gte
    if last_login_date_lte is not None:
        params["last_login_date__lte"] = last_login_date_lte
    if last_login_date_range is not None:
        params["last_login_date__range"] = last_login_date_range
    if last_scan_date_gte is not None:
        params["last_scan_date__gte"] = last_scan_date_gte
    if last_scan_date_lte is not None:
        params["last_scan_date__lte"] = last_scan_date_lte
    if last_scan_date_range is not None:
        params["last_scan_date__range"] = last_scan_date_range
    if last_seed_data_update_time_gte is not None:
        params["last_seed_data_update_time__gte"] = last_seed_data_update_time_gte
    if last_seed_data_update_time_lte is not None:
        params["last_seed_data_update_time__lte"] = last_seed_data_update_time_lte
    if last_seed_data_update_time_range is not None:
        params["last_seed_data_update_time__range"] = last_seed_data_update_time_range
    if mssp_company is not None:
        params["mssp_company"] = mssp_company
    if mssp_company_contains is not None:
        params["mssp_company__contains"] = mssp_company_contains
    if mssp_company_contains_ne is not None:
        params["mssp_company__contains_ne"] = mssp_company_contains_ne
    if mssp_company_endswith is not None:
        params["mssp_company__endswith"] = mssp_company_endswith
    if mssp_company_ne is not None:
        params["mssp_company__ne"] = mssp_company_ne
    if mssp_company_startswith is not None:
        params["mssp_company__startswith"] = mssp_company_startswith
    if name is not None:
        params["name"] = name
    if name_contains is not None:
        params["name__contains"] = name_contains
    if name_contains_ne is not None:
        params["name__contains_ne"] = name_contains_ne
    if name_endswith is not None:
        params["name__endswith"] = name_endswith
    if name_icontains is not None:
        params["name__icontains"] = name_icontains
    if name_intext is not None:
        params["name__intext"] = name_intext
    if name_ne is not None:
        params["name__ne"] = name_ne
    if name_startswith is not None:
        params["name__startswith"] = name_startswith
    if plan_in is not None:
        params["plan__in"] = plan_in
    if risk_score_in is not None:
        params["risk_score__in"] = risk_score_in
    if scan_frequency_in is not None:
        params["scan_frequency__in"] = scan_frequency_in
    if scan_status_in is not None:
        params["scan_status__in"] = scan_status_in
    if tags_contains is not None:
        params["tags__contains"] = tags_contains
    if tags_contains_ne is not None:
        params["tags__contains_ne"] = tags_contains_ne
    if tags_in is not None:
        params["tags__in"] = tags_in
    if tags_isnull is not None:
        params["tags__isnull"] = tags_isnull
    if tags_overlap is not None:
        params["tags__overlap"] = tags_overlap
    if tags_overlap_ne is not None:
        params["tags__overlap_ne"] = tags_overlap_ne
    if ordering is not None:
        params["ordering"] = ordering
    if search is not None:
        params["search"] = search
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset
    if fields is not None:
        params["fields"] = fields

    data = fetch("mssp/sub-account/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_mssp_sub_account(
    company_name: str,
    account_name: str | None = None
) -> str:
    """Get a single MSSP sub-account by company name.

    Args:
        company_name: The sub-account company name (path parameter)
        account_name: Override the default account name from environment (optional)
    """
    path = f"mssp/sub-account/{company_name}/"
    data = fetch(path, account_name=account_name)
    return str(data)

# Scan history endpoint
@mcp.tool()
async def get_scan_history(
    last_scans: int | None = None,
    account_name: str | None = None
) -> str:
    """Get aggregated scan history for the organization.

    Returns detailed information about past scans including scan metadata, asset counts,
    action items breakdown by type and urgency, and changes across scans.

    Args:
        last_scans: Number of most recent scans to retrieve (optional, e.g., 2 for last 2 scans)
        account_name: Override the default account name from environment (optional)

    Returns:
        A list of scan details containing:
        - Scan metadata: timestamp, type, duration, scan ID
        - Asset counts: hosts by type, certificates, connections, logins
        - Action items: total counts, breakdowns by type and urgency
        - Scan changes: opened, closed, and reopened items
        - Infrastructure: IP networks, cloud assets, compromised machines
    """
    params = {}
    if last_scans is not None:
        params["last_scans"] = last_scans

    # Use the effective account name for the URL parameter
    effective_account_name = account_name or ACCOUNT_NAME
    params["account"] = effective_account_name

    data = fetch("ionix-ai/scansdetails/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_discovery_evidence(
    asset: str | None = None,
    account_name: str | None = None
) -> str:
    """Export discovery evidence for a specific asset, explaining why IONIX believes the asset belongs to the organization.

    Returns a list of evidence objects, each containing a "Field Value" (e.g. a WHOIS record value,
    DNS record, or registration detail found on the asset) and a "Reference Field Value" (the
    corresponding value from the organization's confirmed/seed assets that matches it).

    This is useful for understanding the attribution chain that links a discovered asset back to
    the organization, and for validating or auditing asset ownership.

    Args:
        asset: The asset to get discovery evidence for (e.g. domain name, IP address)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if asset is not None:
        params["asset"] = asset

    data = fetch("discovery/org-assets/export-discovery-evidence/", params=params, account_name=account_name)
    return str(data)

# Settings endpoints
@mcp.tool()
async def get_settings_groups(
    account_name: str | None = None
) -> str:
    """Get all groups and subsidiaries configured in the IONIX account.

    Returns a list of groups and subsidiaries defined in the organization's IONIX settings.
    Groups and subsidiaries are used to organize and segment assets across the attack surface.
    This is useful for understanding the organizational structure, scoping reports,
    and filtering assets or action items by group or subsidiary.

    Args:
        account_name: Override the default account name from environment (optional)
    """
    data = fetch("settings/groups/", account_name=account_name)
    return str(data)

# Security Score endpoints
# NOTE: "Security Score" here refers to the IONIX scoring/score/* endpoints, which are
# distinct from the "Attack Surface Risk Score" exposed by the assessments/attack-surface-risk-score/* tools.
@mcp.tool()
async def get_security_score(
    group: str | None = None,
    date: str | None = None,
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get the IONIX Security Score for the organization or a specific group/subsidiary.

    The Security Score is distinct from the Attack Surface Risk Score: it is IONIX's
    overall posture grade for the account (or a specific group), suitable for executive
    reporting and tracking posture over time.

    Args:
        group: Group/subsidiary name. When null or omitted, returns the org-level score (optional)
        date: Date in YYYY-MM-DD format. Without group, returns scores for all entities on that date (optional)
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if group is not None:
        params["group"] = group
    if date is not None:
        params["date"] = date
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("scoring/score/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_security_score_benchmark(
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get the IONIX Security Score benchmark, comparing the organization to peers.

    Returns benchmark data that places the account's Security Score in context against
    industry peers or relevant cohorts. Useful for executive briefings and answering
    "how do we compare to others?". Distinct from the Attack Surface Risk Score.

    Args:
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("scoring/score/benchmark/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_security_score_history(
    group: str | None = None,
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get the historical IONIX Security Score over time for the organization or a group/subsidiary.

    Returns a time series of Security Score values, useful for trend analysis and answering
    "is our security posture improving?". Distinct from the Attack Surface Risk Score.

    Args:
        group: Group/subsidiary name. When null or omitted, returns the org-level history (optional)
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if group is not None:
        params["group"] = group
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("scoring/score/history/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_action_item_open_details(
    id: str,
    global_filter: str | None = None,
    account_name: str | None = None
) -> str:
    """Get the full details of a single open action item by its ID.

    Use this to drill down into a specific action item (e.g. when a user pastes a portal link
    or references an action item ID from a list result). Returns the complete record including
    fields not present in the list views.

    Args:
        id: The action item ID (required)
        global_filter: Optional global filter logic to apply (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if global_filter is not None:
        params["global_filter"] = global_filter

    data = fetch(f"remediation/action-items/open/{id}/", params=params, account_name=account_name)
    return str(data)

# A cache miss generates the summary with an LLM, which can take up to ~2 minutes;
# the default 30s client timeout would abandon it mid-flight.
AI_SUMMARY_TIMEOUT_SECONDS = 120.0


def _normalize_uuid(value: str, name: str) -> tuple[str | None, str | None]:
    """Return (canonical_uuid, error). The API routes only match the lowercase dashed form,
    so uppercase / undashed / urn: inputs are canonicalized rather than sent as typed (-> 404)."""
    try:
        return str(uuid.UUID(str(value).strip())), None
    except ValueError:
        return None, f"Invalid {name} {value!r}: expected a UUID such as 3fa85f64-5717-4562-b3fc-2c963f66afa6"


@mcp.tool()
async def get_action_item_ai_roles(account_name: str | None = None) -> str:
    """List the audiences an action item AI summary can be written for.

    Returns {"roles": [...]}. Pass one of these values as `role` to get_action_item_ai_summary.
    The list is configured per account (not every role is available to every account), so read it here
    instead of hard-coding values.

    Args:
        account_name: Override the default account name from environment (optional)
    """
    data = fetch("remediation/action-items/open/detailed/ai_roles/", account_name=account_name)
    return str(data)


@mcp.tool()
async def get_action_item_ai_summary(
    id: str,
    role: str | None = None,
    account_name: str | None = None
) -> str:
    """Get IONIX's AI-written, plain-language summary of one open action item.

    Explains what the finding is, why it matters for this asset, and how to fix it, written for
    the chosen audience. Returns the summary as markdown text.

    Cost and latency: a summary that was generated before is returned from cache, instantly and
    free. Otherwise IONIX generates it with an LLM, which can take up to ~2 minutes and counts
    against the account's AI query quota (HTTP 429 "Query limit exceeded" once it runs out).
    Request summaries for the specific action items you need, not in bulk over a whole list.

    Args:
        id: The action item ID, a UUID (e.g. from get_action_items_open or a portal ai_id link) (required)
        role: Audience the summary is written for. Defaults to 'detailed'. Matched
            case-insensitively; an unknown value silently falls back to the default. Valid
            values are account-specific - list them with get_action_item_ai_roles (optional)
        account_name: Override the default account name from environment (optional)
    """
    action_item_id, error = _normalize_uuid(id, "action item id")
    if error:
        return str({"error": error})

    # fetch() is blocking; run it off the event loop so a long generation doesn't stall
    # every other request this server is handling.
    data = await asyncio.to_thread(
        fetch,
        f"remediation/action-items/open/detailed/{action_item_id}/ai_summary/",
        params={"role": role},
        account_name=account_name,
        timeout=AI_SUMMARY_TIMEOUT_SECONDS,
    )
    return str(data)

# Configuration tag endpoints
@mcp.tool()
async def get_action_item_tags(
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get all tags configured for action items in the IONIX account.

    Returns the customer's action-item tag taxonomy. Useful for filtering action items
    by the customer's own labels (e.g. team ownership, severity bucket, project tag).

    Args:
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("configuration/tags/action-item-tags/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_company_tags(
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get all company-level tags configured in the IONIX account.

    Returns the customer's company-tag taxonomy, used for organization-wide labeling
    in the IONIX portal.

    Args:
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("configuration/tags/company-tags/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_login_assets_tags(
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get all tags configured for login assets in the IONIX account.

    Returns the customer's login-asset tag taxonomy. Useful for filtering login assets
    by the customer's own labels.

    Args:
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("configuration/tags/login-assets-tags/", params=params, account_name=account_name)
    return str(data)

@mcp.tool()
async def get_org_assets_tags(
    search: str | None = None,
    ordering: str | None = None,
    limit: int | None = None,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """Get all tags configured for organizational assets in the IONIX account.

    Returns the customer's org-asset tag taxonomy. Useful for filtering org assets
    by the customer's own labels (e.g. business unit, environment, owner).

    Args:
        search: Free-text search term (optional)
        ordering: Field to use for ordering results (optional)
        limit: Number of results to return per page (optional)
        offset: The initial index from which to return the results (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = {}
    if search is not None:
        params["search"] = search
    if ordering is not None:
        params["ordering"] = ordering
    if limit is not None:
        params["limit"] = limit
    if offset is not None:
        params["offset"] = offset

    data = fetch("configuration/tags/org-assets-tags/", params=params, account_name=account_name)
    return str(data)

# Threat Center endpoints
#
# Threat Center is IONIX's feed of emerging, high-impact CVEs. Each post covers one or more CVEs
# and carries two per-account counts: potentially affected assets (PA, assets running the
# vulnerable technology) and confirmed findings (CF, assets IONIX validated as exploitable).
# The funnel narrows every newly published CVE down to the ones validated on this account:
#   1 New published CVEs -> 2 External exposure (remotely exploitable, no auth required)
#   -> 3 Affecting your assets (PA > 0) -> 4 Validated exploitable (CF > 0)

THREAT_CENTER_DEFAULT_LIMIT = 20
THREAT_CENTER_MAX_LIMIT = 100
# include_cve_ids makes the funnel build every stage's CVE list server-side, which measured
# ~50s over the default 730-day window (vs ~3s without it).
THREAT_CENTER_FUNNEL_CVE_IDS_TIMEOUT_SECONDS = 90.0
# Funnel stages whose CVE lists are about this account. Stages 1-2 are the global CVE universe:
# thousands of IDs (capped at 5000, truncated) that say nothing about the account and would
# flood the model's context (~180K characters), so their lists are dropped.
_FUNNEL_ACCOUNT_STAGE_IDS = {3, 4}
_POST_ID_RE = re.compile(r"^[0-9a-f]{24}$")


def _threat_center_filters(
    cvss_min: float | None,
    cvss_max: float | None,
    published_after: str | None,
    published_before: str | None,
    has_pa: bool | None,
    has_cf: bool | None,
    global_filter: str | None,
) -> dict[str, Any]:
    """Query params shared by the Threat Center feed, funnel and totals (None values are dropped by fetch)."""
    return {
        "cvss_min": cvss_min,
        "cvss_max": cvss_max,
        "published_after": published_after,
        "published_before": published_before,
        "has_pa": has_pa,
        "has_cf": has_cf,
        "global_filter": global_filter,
    }


def _normalize_post_id(post_id: str) -> tuple[str | None, str | None]:
    """Return (normalized_id, error). Post ids are 24-character hex strings; anything else 404s."""
    normalized = str(post_id).strip().lower()
    if _POST_ID_RE.match(normalized):
        return normalized, None
    return None, (
        f"Invalid post_id {post_id!r}: expected the 24-character hex `_id` of a post "
        "returned by get_threat_center_posts"
    )


@mcp.tool()
async def get_threat_center_posts(
    cvss_min: float | None = None,
    cvss_max: float | None = None,
    published_after: str | None = None,
    published_before: str | None = None,
    stage: int | None = None,
    has_pa: bool | None = None,
    has_cf: bool | None = None,
    global_filter: str | None = None,
    search: str | None = None,
    limit: int | None = THREAT_CENTER_DEFAULT_LIMIT,
    offset: int | None = None,
    account_name: str | None = None
) -> str:
    """List Threat Center posts: IONIX write-ups of emerging CVEs, with this account's exposure to each.

    Sorted newest CVE publish date first. Returns {"count", "next", "previous", "results"}; each
    post has `_id` (pass it as post_id to get_threat_center_post / get_threat_center_post_cve_data),
    title, cves, `severity` (the numeric CVSS-style score, e.g. 9.8; the separate `cvss` field
    is usually null), cve_publish_date, `potentially_affected` and
    `confirmed_findings` counts (null with `pending_next_scan=true` on plans that release
    them after the next scan), `potential_affected_ui_url` / `findings_ui_url` portal links, and
    `agentic_step` / `agentic_state` showing how far IONIX's analysis of the CVE has progressed.
    The list omits the full write-up; fetch it per post with get_threat_center_post.

    To answer "which emerging CVEs affect us", filter with has_pa=True (or stage=3); for
    "which are confirmed exploitable on our assets", use has_cf=True (or stage=4).

    Args:
        cvss_min: CVSS lower bound, 0-10 (optional)
        cvss_max: CVSS upper bound, 0-10 (optional)
        published_after: ISO date or datetime; CVEs published on or after it. The API defaults to the last 730 days (optional)
        published_before: ISO date or datetime; CVEs published on or before it (optional)
        stage: Funnel stage filter: 3 = affecting your assets, 4 = validated exploitable. Only 3 and 4 are accepted (optional)
        has_pa: True to keep only posts with potentially affected assets on this account (optional)
        has_cf: True to keep only posts with confirmed findings on this account (optional)
        global_filter: Group or subsidiary name; scopes the counts (not the post list) to it and its descendants (optional)
        search: Case-insensitive substring match on post title or CVE ID, e.g. "CVE-2025-1234" or "fortinet" (optional)
        limit: Posts per page, 1-100. Defaults to 20 to keep responses small; page with offset (optional)
        offset: Number of posts to skip, for paging (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = _threat_center_filters(
        cvss_min, cvss_max, published_after, published_before, has_pa, has_cf, global_filter
    )
    params.update(
        {
            "stage": stage,
            "search": search,
            "limit": None if limit is None else max(1, min(limit, THREAT_CENTER_MAX_LIMIT)),
            "offset": offset,
        }
    )
    data = fetch("threat-center/", params=params, account_name=account_name)
    return str(data)


@mcp.tool()
async def get_threat_center_post(
    post_id: str,
    global_filter: str | None = None,
    account_name: str | None = None
) -> str:
    """Get one Threat Center post in full: the IONIX write-up and this account's exposure to it.

    Includes everything in the list entry plus the detail the list leaves out: the markdown
    write-up (description), references, read-more links and previously connected posts. Use it
    after get_threat_center_posts to explain a specific emerging threat. The post's decorative
    image (a base64 SVG) is dropped to save context.

    Args:
        post_id: The post's `_id` from get_threat_center_posts (24-character hex) (required)
        global_filter: Group or subsidiary name to scope the exposure counts to (optional)
        account_name: Override the default account name from environment (optional)
    """
    normalized, error = _normalize_post_id(post_id)
    if error:
        return str({"error": error})

    data = fetch(
        f"threat-center/post/{normalized}/",
        params={"global_filter": global_filter},
        account_name=account_name,
    )
    if isinstance(data, dict) and "error" not in data:
        data.pop("image", None)
    return str(data)


@mcp.tool()
async def get_threat_center_post_cve_data(
    post_id: str,
    account_name: str | None = None
) -> str:
    """Get the public vulnerability data (NVD, EPSS) for each CVE a Threat Center post covers.

    Returns a list with one block per CVE (empty when the post is not about a CVE): cve_id,
    cvss and cvss_vector with the decomposed metrics (attack_vector, attack_complexity,
    privileges_required, scope, confidentiality/integrity impact, base_severity), epss and
    epss_percentile (exploit probability), cwe, and published_at. This is global CVE data, so it
    resolves even when the CVE affects none of this account's assets.

    Args:
        post_id: The post's `_id` from get_threat_center_posts (24-character hex) (required)
        account_name: Override the default account name from environment (optional)
    """
    normalized, error = _normalize_post_id(post_id)
    if error:
        return str({"error": error})

    data = fetch(f"threat-center/raw-data/{normalized}/", account_name=account_name)
    return str(data)


@mcp.tool()
async def get_threat_center_funnel(
    cvss_min: float | None = None,
    cvss_max: float | None = None,
    published_after: str | None = None,
    published_before: str | None = None,
    has_pa: bool | None = None,
    has_cf: bool | None = None,
    global_filter: str | None = None,
    include_cve_ids: bool | None = None,
    account_name: str | None = None
) -> str:
    """Get the CVE exposure funnel: how many newly published CVEs end up validated on this account.

    Returns four stages, each with a count, percentage and severity breakdown:
    1 new published CVEs, 2 external exposure (remotely exploitable, no authentication
    required), 3 affecting your assets, 4 validated exploitable on your assets. Accounts without IONIX Live Exposure
    Defense receive stage 1 only. Good for an executive "how exposed are we to new CVEs" view.

    Args:
        cvss_min: CVSS lower bound, 0-10 (optional)
        cvss_max: CVSS upper bound, 0-10 (optional)
        published_after: ISO date or datetime; CVEs published on or after it. The API defaults to the last 730 days (optional)
        published_before: ISO date or datetime; CVEs published on or before it (optional)
        has_pa: True to restrict to CVEs with potentially affected assets on this account (optional)
        has_cf: True to restrict to CVEs with confirmed findings on this account (optional)
        global_filter: Group or subsidiary name; scopes the account-side stages to it and its descendants (optional)
        include_cve_ids: True to also list the CVE IDs in stages 3 and 4 (the CVEs affecting / validated on
            this account). Stage 1-2 lists are global and omitted. Slow: up to ~1 minute over the default
            date range, so narrow with published_after when possible. For per-CVE detail prefer
            get_threat_center_posts with stage=3 or 4. Default false (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = _threat_center_filters(
        cvss_min, cvss_max, published_after, published_before, has_pa, has_cf, global_filter
    )
    params["include_cve_ids"] = include_cve_ids
    if not include_cve_ids:
        data = fetch("threat-center/funnel/", params=params, account_name=account_name)
        return str(data)

    # Slow path: run off the event loop with a longer timeout, and keep only the
    # account-specific CVE lists.
    data = await asyncio.to_thread(
        fetch,
        "threat-center/funnel/",
        params=params,
        account_name=account_name,
        timeout=THREAT_CENTER_FUNNEL_CVE_IDS_TIMEOUT_SECONDS,
    )
    if isinstance(data, dict) and isinstance(data.get("stages"), list):
        for stage in data["stages"]:
            if isinstance(stage, dict) and stage.get("id") not in _FUNNEL_ACCOUNT_STAGE_IDS:
                stage.pop("cve_ids", None)
                stage.pop("truncated", None)
    return str(data)


@mcp.tool()
async def get_threat_center_totals(
    cvss_min: float | None = None,
    cvss_max: float | None = None,
    published_after: str | None = None,
    published_before: str | None = None,
    stage: int | None = None,
    has_pa: bool | None = None,
    has_cf: bool | None = None,
    global_filter: str | None = None,
    account_name: str | None = None
) -> str:
    """Get aggregate Threat Center totals for a filter set, without paging through posts.

    Returns total_posts, total_potentially_affected, total_confirmed_findings, a severity
    breakdown (critical/high/medium/low CVE counts by CVSS), and last_synced_at (when the counts
    were last recomputed). Takes the same
    filters as get_threat_center_posts, so it is the cheap way to answer "how many" questions.

    Args:
        cvss_min: CVSS lower bound, 0-10 (optional)
        cvss_max: CVSS upper bound, 0-10 (optional)
        published_after: ISO date or datetime; CVEs published on or after it. The API defaults to the last 730 days (optional)
        published_before: ISO date or datetime; CVEs published on or before it (optional)
        stage: Funnel stage filter: 3 = affecting your assets, 4 = validated exploitable. Only 3 and 4 are accepted (optional)
        has_pa: True to count only posts with potentially affected assets on this account (optional)
        has_cf: True to count only posts with confirmed findings on this account (optional)
        global_filter: Group or subsidiary name; scopes the totals to it and its descendants (optional)
        account_name: Override the default account name from environment (optional)
    """
    params = _threat_center_filters(
        cvss_min, cvss_max, published_after, published_before, has_pa, has_cf, global_filter
    )
    params["stage"] = stage
    data = fetch("threat-center/summary/", params=params, account_name=account_name)
    return str(data)


def main():
    """Main entry point for the IONIX MCP server."""
    api_key = os.getenv("IONIX_API_KEY")
    mcp.run(transport='stdio')

if __name__ == "__main__":
    main()
