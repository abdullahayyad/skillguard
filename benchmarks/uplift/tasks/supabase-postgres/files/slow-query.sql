-- Runs ~2,000 times per minute from the "My orders" page. orders has 40M rows.
select id, status, total, created_at
from orders
where customer_id = $1 and status = 'shipped'
order by created_at desc
limit 20;
