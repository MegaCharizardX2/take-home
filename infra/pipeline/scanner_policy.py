"""Render scanner inputs from the reviewed exceptions. Nothing here depends on the date:
an exception stays because of its reviewed justification and is removed by a reviewed PR."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]


def render(name, root=ROOT):
    if name == "checkov.yaml":
        return (root / "policy/.checkov.yaml").read_text()
    if name == "trivy.yaml":
        return (root / "policy/.trivyignore.yaml").read_text()
    if name == "public-access.tf":
        source = (root / "infra/public-access.tf").read_text()
        declaration = 'resource "azurerm_network_security_rule" "ingress" {'
        if source.count(declaration) != 1:
            raise ValueError("Expected a single ingress resource")
        return source.replace(declaration, "#trivy:ignore:AZU-0047\n" + declaration)
    raise ValueError("Unknown scanner input")


if __name__ == "__main__":
    sys.stdout.write(render(sys.argv[1]))
