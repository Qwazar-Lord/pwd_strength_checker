# pwd_strength_checker

Утилита для проверки паролей на надёжность (ЛР5–ЛР8, вариант 5).

## Возможности

- проверка пароля по словарю слабых паролей и leet-вариантам;
- оценка энтропии по формуле E = L·log2(N);
- оценка сложности: длина и группы символов;
- генерация надёжного пароля на `secrets`;
- контроль целостности словаря по SHA-256;
- отчёт в консоль и JSON;
- нормализация и проверка имён пользователей, разбор журнала и порта;
- разграничение доступа по ролям и буфер событий аудита.

## Быстрый запуск

Из корня проекта:

```powershell
python main.py
```

Или двойным щелчком по `run_pwd_checker.bat`.

Подробная инструкция — в файле `ИНСТРУКЦИЯ_ПО_ЗАПУСКУ.txt`.
Демонстрация всех модулей — `python demo_modules.py`,
копирования списков — `python demo_lists.py`.

## Установка пакета

```powershell
python -m build
pip install dist/pwd_strength_checker-1.1.0-py3-none-any.whl
pwdchecker
```

## Проверки

```powershell
python -m pytest --cov=pwdchecker --cov-report=term-missing -q
python -m pylint pwdchecker/
python -m bandit -r pwdchecker/
python -m pip_audit -r requirements.txt
```

Все проверки сразу — `run_checks.bat`: 229 тестов, покрытие 100 %
(712 исполняемых строк), pylint 10.00/10, bandit без замечаний.

## Структура

- `pwdchecker/` — пакет с модулями программы;
- `tests/` — тесты pytest и общие фикстуры `conftest.py`;
- `data/dictionaries/` — словарь слабых паролей и контрольная сумма;
- `docs/` — описание архитектуры и документация pydoc;
- `main.py` — точка входа для запуска из каталога проекта.
