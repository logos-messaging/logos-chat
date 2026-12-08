-- Renames the stored conversation type group_v1 to GroupV1, the type's own name
-- Migration: 010_conversation_type_names

UPDATE conversations SET convo_type = 'GroupV1' WHERE convo_type = 'group_v1';
