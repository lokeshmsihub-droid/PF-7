"""
Software Component Consolidator and Deduplication.
Native implementation of Package.merge() architecture.
Merges multiple discoveries of the same package across manifests, lockfiles, and container layers into one canonical component.
"""
from typing import Dict, List
from .models import CanonicalComponent, PackageLocation


class ComponentMerger:
    """Consolidates software components by content identity."""

    @classmethod
    def merge(cls, components: List[CanonicalComponent]) -> List[CanonicalComponent]:
        merged_map: Dict[str, CanonicalComponent] = {}

        for comp in components:
            key = f"{comp.ecosystem.lower()}:{comp.name.lower()}:{comp.version}"
            if key not in merged_map:
                merged_map[key] = comp
            else:
                existing = merged_map[key]
                cls._merge_into(existing, comp)

        return list(merged_map.values())

    @classmethod
    def _merge_into(cls, target: CanonicalComponent, source: CanonicalComponent):
        # Merge locations avoiding duplicates
        seen_locs = {(loc.file_path, loc.line_number, loc.layer_id) for loc in target.locations}
        for loc in source.locations:
            loc_key = (loc.file_path, loc.line_number, loc.layer_id)
            if loc_key not in seen_locs:
                target.locations.append(loc)
                seen_locs.add(loc_key)

        # Merge licenses
        for lic in source.licenses:
            if lic not in target.licenses:
                target.licenses.append(lic)

        # Merge dependencies
        for dep in source.dependencies:
            if dep not in target.dependencies:
                target.dependencies.append(dep)

        # Merge found_by
        for fb in source.found_by:
            if fb not in target.found_by:
                target.found_by.append(fb)

        # Merge CPEs
        for cpe in source.cpes:
            if cpe not in target.cpes:
                target.cpes.append(cpe)

        # Direct dependency priority
        if source.direct:
            target.direct = True

        # Merge metadata
        target.metadata.update(source.metadata)
