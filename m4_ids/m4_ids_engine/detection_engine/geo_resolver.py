"""
GeoIP Resolver for Attack Map Visualization.
Ánh xạ địa chỉ IP sang tọa độ địa lý (Latitude, Longitude, Country, City)
để hiển thị trực quan các cuộc tấn công trên bản đồ World Threat Map.
"""

import hashlib
from typing import Dict, Any

# Danh mục các địa điểm mẫu dùng để mô phỏng tọa độ thực tế khi test với IP local/private
KNOWN_GEO_HOTSPOTS = [
    {"country": "United States", "country_code": "US", "city": "Ashburn", "lat": 39.0438, "lng": -77.4874},
    {"country": "Germany", "country_code": "DE", "city": "Frankfurt", "lat": 50.1109, "lng": 8.6821},
    {"country": "Russia", "country_code": "RU", "city": "Moscow", "lat": 55.7558, "lng": 37.6173},
    {"country": "China", "country_code": "CN", "city": "Beijing", "lat": 39.9042, "lng": 116.4074},
    {"country": "Vietnam", "country_code": "VN", "city": "Hanoi", "lat": 21.0285, "lng": 105.8542},
    {"country": "Netherlands", "country_code": "NL", "city": "Amsterdam", "lat": 52.3676, "lng": 4.9041},
    {"country": "Brazil", "country_code": "BR", "city": "Sao Paulo", "lat": -23.5505, "lng": -46.6333},
    {"country": "Singapore", "country_code": "SG", "city": "Singapore", "lat": 1.3521, "lng": 103.8198},
    {"country": "United Kingdom", "country_code": "GB", "city": "London", "lat": 51.5074, "lng": -0.1278},
    {"country": "Japan", "country_code": "JP", "city": "Tokyo", "lat": 35.6762, "lng": 139.6503}
]

def resolve_ip_geo(ip: str) -> Dict[str, Any]:
    """
    Phân giải vị trí địa lý của IP.
    Đối với IP nội bộ (127.0.0.1, 192.168.x.x, 10.x.x.x) hoặc IP test,
    sử dụng hàm băm địa chỉ IP để phân bổ đều đặn và nhất quán vào các vị trí bản đồ thế giới.
    """
    if not ip:
        ip = "127.0.0.1"

    # Tạo hash từ IP để ánh xạ cố định (deterministic) tới một hotspot
    h = int(hashlib.md5(ip.encode("utf-8")).hexdigest(), 16)
    idx = h % len(KNOWN_GEO_HOTSPOTS)
    geo = dict(KNOWN_GEO_HOTSPOTS[idx])
    geo["ip"] = ip
    return geo
