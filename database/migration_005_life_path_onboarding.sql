BEGIN;

ALTER TABLE public.users
    ALTER COLUMN primary_goal_category DROP NOT NULL,
    ALTER COLUMN savings_goal DROP NOT NULL,
    ALTER COLUMN target_savings_date DROP NOT NULL;

COMMIT;