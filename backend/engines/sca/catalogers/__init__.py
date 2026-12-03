"""
SCA Catalogers Subsystem.
"""
from .alpine import AlpineCataloger
from .base import CatalogError, CatalogResult, Cataloger
from .debian import DebianCataloger
from .golang import GolangCataloger
from .java import JavaCataloger
from .npm import NpmCataloger
from .python import PythonCataloger
from .registry import CatalogerRegistry
from .rpm import RpmCataloger
from .web import WebCataloger

__all__ = [
    "Cataloger",
    "CatalogResult",
    "CatalogError",
    "CatalogerRegistry",
    "PythonCataloger",
    "NpmCataloger",
    "GolangCataloger",
    "JavaCataloger",
    "DebianCataloger",
    "AlpineCataloger",
    "RpmCataloger",
    "WebCataloger",
]
