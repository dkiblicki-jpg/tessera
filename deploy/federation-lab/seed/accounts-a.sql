INSERT INTO accounts (id, status, localpart)
VALUES (gen_random_uuid(), 'active', 'alice')
ON CONFLICT DO NOTHING;
