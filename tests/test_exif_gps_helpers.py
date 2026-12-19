"""
Unit tests for modules.reverse_image.exif_extractor GPS helpers.
"""

from fractions import Fraction

import pytest

from modules.reverse_image.exif_extractor import _parse_gps, _to_decimal


class TestToDecimal:
    def test_dms_tuple_north(self):
        # 37 degrees, 25 minutes, 15 seconds North
        dms = ((37, 1), (25, 1), (15, 1))
        result = _to_decimal(dms, "N")
        assert result == pytest.approx(37.4208, abs=0.01)

    def test_dms_tuple_south_negative(self):
        dms = ((37, 1), (25, 1), (15, 1))
        result = _to_decimal(dms, "S")
        assert result < 0
        assert result == pytest.approx(-37.4208, abs=0.01)

    def test_dms_tuple_west_negative(self):
        dms = ((122, 1), (0, 1), (0, 1))
        result = _to_decimal(dms, "W")
        assert result == pytest.approx(-122.0, abs=0.001)

    def test_handles_ifdrational_like(self):
        class RationalStub:
            def __init__(self, n, d):
                self.numerator = n
                self.denominator = d

        dms = (RationalStub(40, 1), RationalStub(30, 1), RationalStub(0, 1))
        result = _to_decimal(dms, "N")
        assert result == pytest.approx(40.5, abs=0.001)

    def test_invalid_returns_none(self):
        assert _to_decimal(None, "N") is None
        assert _to_decimal("bogus", "N") is None


class TestParseGps:
    def test_empty_returns_empty(self):
        assert _parse_gps({}) == {}

    def test_full_gps_info_parsed(self):
        # GPSTAG ids: 1=LatRef, 2=Lat, 3=LonRef, 4=Lon, 5=AltRef, 6=Alt
        gps_ifd = {
            1: "N",
            2: ((48, 1), (51, 1), (30, 1)),  # ~48.8583°
            3: "E",
            4: ((2, 1), (17, 1), (40, 1)),  # ~2.2945°
        }
        result = _parse_gps(gps_ifd)
        assert "latitude" in result
        assert "longitude" in result
        assert result["latitude"] == pytest.approx(48.858, abs=0.01)
        assert result["longitude"] == pytest.approx(2.294, abs=0.01)
        assert "map_url" in result
        assert "google.com/maps" in result["map_url"]
