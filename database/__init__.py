"""Database package for TRUSTLENS."""

from database.db import (
    clear_history,
    delete_history_entry,
    get_analysis_by_id,
    get_contact_messages,
    get_history,
    init_db,
    save_analysis,
    save_contact_message,
)

__all__ = [
    "init_db",
    "save_analysis",
    "get_history",
    "get_analysis_by_id",
    "delete_history_entry",
    "clear_history",
    "save_contact_message",
    "get_contact_messages",
]
