create table customers (
  id serial primary key,
  email varchar(255) not null,
  created_at timestamp default now()
);

create table orders (
  id serial primary key,
  customer_id int references customers(id),
  status varchar(20) not null,
  total float not null,
  created_at timestamp default now()
);
