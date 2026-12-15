--liquibase formatted sql

--changeset sekanko:015-security-event-actor
--comment: Who did it (an administrator, or the user in another role), kept apart from details so the personal data export can leave it out.

ALTER TABLE security_event ADD COLUMN actor varchar(100);

--rollback ALTER TABLE security_event DROP COLUMN actor;
