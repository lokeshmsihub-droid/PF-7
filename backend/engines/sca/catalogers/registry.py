"""
Cataloger Registry and Execution Planner.
Native implementation of cataloging task execution pipeline.
Selects applicable ecosystem catalogers, executes discovery, and consolidates canonical components.
"""
import threading
import time
from typing import Dict, List, Tuple

from ..components.merge import ComponentMerger
from ..components.models import CanonicalComponent, ComponentRelationship
from ..source.resolver import FileResolver
from .alpine import AlpineCataloger
from .base import CatalogError, Cataloger
from .debian import DebianCataloger
from .golang import GolangCataloger
from .java import JavaCataloger
from .npm import NpmCataloger
from .python import PythonCataloger
from .rpm import RpmCataloger
from .web import WebCataloger

_CATALOG_CACHE: Dict[str, Tuple[float, List[CanonicalComponent], List[ComponentRelationship], List[CatalogError]]] = {}
_CATALOG_LOCK = threading.Lock()


class CatalogerRegistry:
    """Manages built-in catalogers, applicability selection, and consolidation."""

    _DEFAULT_CATALOGERS: List[Cataloger] = [
        PythonCataloger(),
        NpmCataloger(),
        GolangCataloger(),
        JavaCataloger(),
        DebianCataloger(),
        AlpineCataloger(),
        RpmCataloger(),
        WebCataloger(),
    ]

    @classmethod
    def get_all_catalogers(cls) -> List[Cataloger]:
        return list(cls._DEFAULT_CATALOGERS)

    @classmethod
    def get_applicable(cls, resolver: FileResolver) -> List[Cataloger]:
        applicable = []
        for cat in cls._DEFAULT_CATALOGERS:
            try:
                if cat.applicable(resolver):
                    applicable.append(cat)
            except Exception:
                pass
        return applicable

    @classmethod
    def run_cataloging(
        cls, resolver: FileResolver
    ) -> Tuple[List[CanonicalComponent], List[ComponentRelationship], List[CatalogError]]:
        """
        Executes applicable catalogers, aggregates discovered items, and merges duplicates.
        """
        cache_key = str(getattr(resolver, "root_dir", ""))
        now = time.time()
        with _CATALOG_LOCK:
            if cache_key in _CATALOG_CACHE:
                cached_time, c, r, e = _CATALOG_CACHE[cache_key]
                if now - cached_time < 300.0:
                    return list(c), list(r), list(e)

        applicable_catalogers = cls.get_applicable(resolver)
        raw_components: List[CanonicalComponent] = []
        relationships: List[ComponentRelationship] = []
        errors: List[CatalogError] = []

        for cat in applicable_catalogers:
            try:
                res = cat.catalog(resolver)
                raw_components.extend(res.components)
                relationships.extend(res.relationships)
                errors.extend(res.errors)
            except Exception as e:
                errors.append(
                    CatalogError(
                        cataloger_name=cat.name,
                        file_path="workspace",
                        message=str(e),
                    )
                )

        # Consolidate duplicate package discoveries across manifests/layers into single canonical components
        merged_components = ComponentMerger.merge(raw_components)

        with _CATALOG_LOCK:
            _CATALOG_CACHE[cache_key] = (now, merged_components, relationships, errors)

        return merged_components, relationships, errors
