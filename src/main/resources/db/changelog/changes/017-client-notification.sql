--liquibase formatted sql

--changeset sekanko:017-client-notification
--comment: Outbox of account deletion notifications for client applications (Security Event Tokens, RFC 8417/8935). One row per deleted account and client with a notification URI; the row is deleted when the client accepts the event or gives up after sekanko.client-notification.max-age. subject is the id of the deleted account (sub of its tokens), kept only until delivery.

CREATE TABLE client_notification (
    id              uuid         NOT NULL,
    client_id       varchar(100) NOT NULL,
    subject         uuid         NOT NULL,
    created_at      timestamptz  NOT NULL,
    attempts        int          NOT NULL DEFAULT 0,
    next_attempt_at timestamptz  NOT NULL,
    last_error      varchar(500),
    CONSTRAINT pk_client_notification PRIMARY KEY (id)
);

CREATE INDEX ix_client_notification_next_attempt ON client_notification (next_attempt_at);

--rollback DROP TABLE client_notification;
