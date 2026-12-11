# pwd_strength_checker

Утилита для проверки паролей на надёжность (ЛР5, вариант 5).

## Быстрый запуск

Из корня проекта:

```powershell
python main.py
```

Или двойным щелчком по `run_pwd_checker.bat`.

Подробная инструкция — в файле `ИНСТРУКЦИЯ_ПО_ЗАПУСКУ.txt`.
Демонстрация всех модулей — `python demo_modules.py`.

## Проверки

```powershell
python -m pytest --cov=src --cov-report=term-missing -q
python -m pylint src/
python -m bandit -r src/
```

Все проверки сразу — `run_checks.bat`.

## Структура

- `src/` — модули программы;
- `tests/` — тесты pytest;
- `data/dictionaries/` — словарь слабых паролей;
- `docs/` — описание архитектуры;
- `main.py` — точка входа.
