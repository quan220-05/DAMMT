"""
Module 1: Asset Proxy & CORS Filter.
Xây dựng bộ lọc /__proxy_asset để tải các tài nguyên CSS, JS, Ảnh từ CDN ngoài
và tự động xử lý CORS headers cũng như tối ưu bộ nhớ Buffer RAM.
"""

import threading
import urllib.parse
from collections import OrderedDict
from typing import Dict, Any
import requests
from fastapi import Response
from fastapi.responses import Response as FastApiResponse

# In-memory LRU Buffer RAM cache có kiểm soát giới hạn tổng dung lượng 50MB
ASSET_CACHE: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
MAX_CACHE_SIZE_BYTES = 50 * 1024 * 1024  # 50 MB RAM buffer
MAX_SINGLE_ASSET_BYTES = 5 * 1024 * 1024  # Tối đa 5 MB mỗi file đơn lẻ
_cache_lock = threading.Lock()
_current_cache_bytes = 0
_cache_hits = 0
_cache_misses = 0
_cache_evictions = 0

def put_asset_in_cache(url: str, content: bytes, content_type: str, max_total_bytes: int = MAX_CACHE_SIZE_BYTES) -> bool:
    """
    Thêm tài nguyên vào RAM Cache theo cơ chế LRU (Least Recently Used).
    Nếu tổng dung lượng vượt quá max_total_bytes, tự động đẩy các phần tử cũ nhất ra ngoài.
    """
    global _current_cache_bytes, _cache_evictions
    item_size = len(content)
    if item_size > MAX_SINGLE_ASSET_BYTES or item_size > max_total_bytes:
        return False

    with _cache_lock:
        if url in ASSET_CACHE:
            old_item = ASSET_CACHE.pop(url)
            _current_cache_bytes -= len(old_item["content"])

        while _current_cache_bytes + item_size > max_total_bytes and ASSET_CACHE:
            _, evicted_item = ASSET_CACHE.popitem(last=False)
            _current_cache_bytes -= len(evicted_item["content"])
            _cache_evictions += 1

        ASSET_CACHE[url] = {
            "content": content,
            "content_type": content_type,
            "size": item_size
        }
        _current_cache_bytes += item_size
        return True

def get_asset_cache_stats() -> Dict[str, Any]:
    with _cache_lock:
        return {
            "items_count": len(ASSET_CACHE),
            "current_bytes": _current_cache_bytes,
            "max_bytes": MAX_CACHE_SIZE_BYTES,
            "hits": _cache_hits,
            "misses": _cache_misses,
            "evictions": _cache_evictions,
            "keys": list(ASSET_CACHE.keys())
        }

def clear_asset_cache():
    global _current_cache_bytes, _cache_hits, _cache_misses, _cache_evictions
    with _cache_lock:
        ASSET_CACHE.clear()
        _current_cache_bytes = 0
        _cache_hits = 0
        _cache_misses = 0
        _cache_evictions = 0

def handle_proxy_asset(target_asset_url: str) -> FastApiResponse:
    """
    Tải tài nguyên từ CDN ngoài và trả về kèm CORS headers
    """
    global _cache_hits, _cache_misses
    if not target_asset_url:
        return FastApiResponse(
            content=b"Missing asset url",
            status_code=400,
            media_type="text/plain"
        )

    try:
        decoded_url = urllib.parse.unquote(target_asset_url)
    except Exception:
        decoded_url = target_asset_url

    # Kiểm tra cache trong RAM (LRU Hit -> Đưa lên đầu danh sách mới sử dụng)
    with _cache_lock:
        if decoded_url in ASSET_CACHE:
            ASSET_CACHE.move_to_end(decoded_url)
            cached_item = ASSET_CACHE[decoded_url]
            _cache_hits += 1
            headers = get_cors_headers(cached_item["content_type"])
            headers["X-Asset-Cache"] = "HIT"
            return FastApiResponse(
                content=cached_item["content"],
                status_code=200,
                media_type=cached_item["content_type"],
                headers=headers
            )
        _cache_misses += 1

    try:
        # Tải tài nguyên với stream để tối ưu Buffer RAM
        resp = requests.get(decoded_url, timeout=5.0, stream=True)
        content_type = resp.headers.get("Content-Type", "application/octet-stream")
        content = resp.content

        # Lưu cache với cơ chế LRU Eviction tự động khi vượt 50MB
        put_asset_in_cache(decoded_url, content, content_type)

        headers = get_cors_headers(content_type)
        headers["X-Asset-Cache"] = "MISS"
        return FastApiResponse(
            content=content,
            status_code=resp.status_code,
            media_type=content_type,
            headers=headers
        )
    except Exception as e:
        return FastApiResponse(
            content=f"Asset Proxy Error: {str(e)}".encode("utf-8"),
            status_code=502,
            media_type="text/plain",
            headers=get_cors_headers("text/plain")
        )

def get_cors_headers(content_type: str) -> dict:
    return {
        "Access-Control-Allow-Origin": "*",
        "Access-Control-Allow-Methods": "GET, HEAD, OPTIONS",
        "Access-Control-Allow-Headers": "*",
        "Access-Control-Max-Age": "86400",
        "Cache-Control": "public, max-age=3600",
        "X-Proxied-Asset": "true"
    }
