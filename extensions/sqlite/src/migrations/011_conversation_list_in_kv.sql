-- Moves the conversation list into the kv table, where core keeps it
-- Migration: 011_conversation_list_in_kv

-- Core's list is the scope (Conversations, ''): a conversation's id as the key, its type's name
-- as the value. kv's key and value are BLOBs, and a TEXT never equals a BLOB, hence the casts.
INSERT INTO kv (ns, instance, key, value)
SELECT 'Conversations', '', CAST(local_convo_id AS BLOB), CAST(convo_type AS BLOB)
FROM conversations;

DROP TABLE IF EXISTS conversations;
