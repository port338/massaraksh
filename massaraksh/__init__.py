"""massaraksh — обезличивание запросов к LLM с обратимым восстановлением."""
from .detect import Entity, detect  # noqa: F401
from .mask import (MaskResult, StreamRestorer, mask_messages, mask_text,  # noqa: F401
                   restore_deep, restore_text)
from .vault import Vault  # noqa: F401

__version__ = "0.1.0"
__all__ = ["Entity", "detect", "Vault", "mask_text", "mask_messages",
           "restore_text", "restore_deep", "StreamRestorer", "MaskResult"]
