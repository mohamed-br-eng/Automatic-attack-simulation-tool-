"""P5-owned knowledge retrieval and optional read-only local model assistant."""
from .retrieval import KnowledgeBase, build_context
from .assistant import AssistantService

__all__ = ["KnowledgeBase", "build_context", "AssistantService"]
