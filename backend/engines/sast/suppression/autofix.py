"""
Autofix Generator for SAST Findings.
Native implementation of Autofix.ml.
Generates code fixes by substituting metavariable bindings into fix templates.
"""
from typing import Dict, Optional
from ..models import MetavariableBinding


class AutoFixGenerator:
    """Substitutes bound metavariables into remediation fix templates."""

    @classmethod
    def generate_fix(
        cls,
        fix_template: Optional[str],
        bindings: Dict[str, MetavariableBinding],
    ) -> Optional[str]:
        if not fix_template:
            return None

        result = fix_template
        for var_name, mvar in bindings.items():
            if var_name in result:
                result = result.replace(var_name, mvar.text)

        return result
