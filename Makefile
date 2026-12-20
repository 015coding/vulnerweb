.PHONY: up reset down logs report verify
up:
	@[ -f .env ] || ./scripts/gen-env.sh
	@mkdir -p logs && touch logs/requests.jsonl && chmod 777 logs && chmod 666 logs/requests.jsonl
	docker compose up --build -d
reset:
	docker compose down -v --remove-orphans
	rm -f logs/requests.jsonl
	./scripts/gen-env.sh
	@mkdir -p logs && touch logs/requests.jsonl && chmod 777 logs && chmod 666 logs/requests.jsonl
	docker compose up --build -d
down:
	docker compose down
logs:
	@tail -f logs/requests.jsonl
report:
	@python3 scripts/report.py
verify:
	@python3 solution/solve.py
