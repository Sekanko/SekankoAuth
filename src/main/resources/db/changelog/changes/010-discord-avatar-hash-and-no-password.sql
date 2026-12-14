--liquibase formatted sql

--changeset sekanko:010-discord-avatar-hash-and-no-password
--comment: avatar_url always held the Discord avatar hash, not a URL. Accounts created by a Discord login (technical login discord_<id>) lose their random password: a missing password now marks an account without local login, so local accounts can be linked to Discord too.

ALTER TABLE sekanko_users
    RENAME COLUMN avatar_url TO discord_avatar_hash;

UPDATE sekanko_users
SET password = NULL
WHERE discord_id IS NOT NULL
  AND login = 'discord_' || discord_id;

--rollback ALTER TABLE sekanko_users RENAME COLUMN discord_avatar_hash TO avatar_url;
