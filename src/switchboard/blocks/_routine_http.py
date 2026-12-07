import aiohttp
from yarl import URL


async def post_json(
    session: aiohttp.ClientSession, url: URL, body: bytes, headers: dict[str, str],
) -> tuple[int, str | None]:
    async with session.post(url, headers=headers, data=body, allow_redirects=False) as response:
        return response.status, response.headers.get("Retry-After")
