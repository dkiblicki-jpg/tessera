INSERT INTO accounts (id, status, localpart)
VALUES (gen_random_uuid(), 'active', 'bob')
ON CONFLICT DO NOTHING;
