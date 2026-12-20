"""Provider interface. No live adapters in Phase 2.1."""
from abc import ABC, abstractmethod
from scripts.agentic_ai.intelligence_models import Evidence, Candidate

class Provider(ABC):
    name: str
    supported_types: frozenset

    @abstractmethod
    def lookup(self, candidate: Candidate) -> Evidence:
        """Return pending evidence; never submit files or visit indicator URLs."""
        raise NotImplementedError
