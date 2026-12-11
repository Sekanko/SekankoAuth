--liquibase formatted sql

--changeset sekanko:003-seed-roles
--comment: Base roles required by RoleService (sekanko.base.role / sekanko.admin.role)

INSERT INTO roles (id, name) VALUES
    (gen_random_uuid(), 'ROLE_USER'),
    (gen_random_uuid(), 'ROLE_ADMIN')
ON CONFLICT (name) DO NOTHING;

--rollback DELETE FROM roles WHERE name IN ('ROLE_USER', 'ROLE_ADMIN');
