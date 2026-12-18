-- SHOW CREATE TABLE customers
Table	Create Table
customers	CREATE TABLE `customers` (
  `id` int(11) NOT NULL,
  `name` varchar(60) DEFAULT NULL,
  `country` char(2) DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci

-- SHOW CREATE TABLE events
Table	Create Table
events	CREATE TABLE `events` (
  `id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `kind` varchar(16) DEFAULT NULL,
  `ts` datetime DEFAULT NULL,
  `value` double DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=DUCKDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci

-- SHOW CREATE TABLE gen_col
Table	Create Table
gen_col	CREATE TABLE `gen_col` (
  `id` int(11) NOT NULL,
  `a` int(11) DEFAULT NULL,
  `b` int(11) GENERATED ALWAYS AS (`a` * 2) VIRTUAL,
  PRIMARY KEY (`id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci

-- SHOW CREATE TABLE no_pk_events
Table	Create Table
no_pk_events	CREATE TABLE `no_pk_events` (
  `a` int(11) DEFAULT NULL,
  `b` int(11) DEFAULT NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci

-- SHOW CREATE TABLE orders
Table	Create Table
orders	CREATE TABLE `orders` (
  `id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `amount` decimal(12,2) DEFAULT NULL,
  `created_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`),
  KEY `customer_id` (`customer_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci

-- SHOW CREATE TABLE sales_fact
Table	Create Table
sales_fact	CREATE TABLE `sales_fact` (
  `id` int(11) NOT NULL,
  `customer_id` int(11) DEFAULT NULL,
  `product` int(11) DEFAULT NULL,
  `qty` int(11) DEFAULT NULL,
  `price` decimal(10,2) DEFAULT NULL,
  `sold_at` datetime DEFAULT NULL,
  PRIMARY KEY (`id`)
) ENGINE=DUCKDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_uca1400_ai_ci

