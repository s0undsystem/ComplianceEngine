"""Azure Resource Graph collector - the ``api`` shape, not yet wired up.

Deliberately still a stub. Wiring it needs a read-only service principal, and
returning invented data in the meantime would put unearned green on the heat
map. It raises rather than returning a hollow pass, so a definition pointing at
it fails loudly during ``collect`` instead of quietly producing nothing.

When it lands it should record, in ``Result.provenance``: the KQL executed, the
subscriptions in scope, and the total row count versus rows returned. That last
pair is what lets an assessor see the whole POPULATION rather than one sampled
device, which is the advantage a screenshot can never offer.
"""

from __future__ import annotations

from .base import Collector, Result


class AzureResourceGraphCollector(Collector):
    """Query Azure Resource Graph for configuration facts."""

    kind = "api"

    def run(self) -> Result:
        raise NotImplementedError(
            "the Azure Resource Graph collector is not wired up yet. It needs "
            "a read-only service principal (Reader on the in-scope "
            "subscriptions) and the KQL to run in config.query."
        )
