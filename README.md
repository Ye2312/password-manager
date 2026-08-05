# Password Manager

Консольный менеджер паролей на C++17. Хранит учётные данные в локальном зашифрованном файле: содержимое шифруется AES-256-CBC, ключ выводится из мастер-пароля, доступ к хранилищу возможен только после его ввода.

## Возможности

- **Мастер-пароль** — установка и проверка при входе в хранилище
- **Шифрование** — AES-256-CBC (OpenSSL), случайные salt и IV на каждое сохранение
- **Вывод ключа** — PBKDF2-HMAC-SHA256, 10 000 итераций, 16-байтовый salt
- **Записи** — добавление сервиса, логина, пароля и заметок
- **Поиск** — по названию сервиса или логину
- **Редактирование и удаление** записей
- **Генератор паролей** — настраиваемая длина и набор символов
- **CLI** — меню в консоли

## Формат хранилища

Файл хранилища имеет вид `salt (16 байт) || IV (16 байт) || ciphertext`. Salt восстанавливается при открытии и используется для повторного вывода ключа из мастер-пароля, IV генерируется заново при каждой записи.

## Сборка

Зависимости: CMake ≥ 3.15, OpenSSL 3, nlohmann-json, компилятор с поддержкой C++17.

```bash
brew install openssl@3 nlohmann-json cmake

git clone --recurse-submodules https://github.com/Ye2312/password-manager.git
cd password-manager

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j
```

Если репозиторий уже склонирован без submodule:

```bash
git submodule update --init --recursive
```

## Запуск

```bash
./build/password_manager
```

## Тесты

Unit-тесты на GoogleTest покрывают криптографический слой и логику хранилища:

```bash
cd build && ctest --output-on-failure
```

## Документация

```bash
doxygen docs/Doxyfile.in
open docs/html/index.html
```

## Структура проекта

```
include/     crypto.h, password_manager.h — интерфейсы
src/         crypto.cpp, password_manager.cpp, main.cpp
tests/       test_crypto.cpp, test_password_manager.cpp, googletest (submodule)
docs/        Doxyfile.in
```

## Ограничения

Учебный проект, для хранения реальных секретов не предназначен. Осознанные слабые места текущей реализации:

- **KDF.** PBKDF2 с 10 000 итераций — заметно ниже актуальной рекомендации OWASP (600 000 для PBKDF2-HMAC-SHA256) и не является memory-hard, в отличие от Argon2id или scrypt. Это делает перебор мастер-пароля на GPU дешевле, чем следовало бы.
- **Отсутствие аутентификации шифротекста.** CBC без MAC не защищает от модификации файла хранилища: изменения в шифротексте не будут обнаружены. Правильное решение — AEAD-режим (AES-GCM) или схема encrypt-then-MAC.
- **Работа с секретами в памяти.** Мастер-пароль и производный ключ хранятся в `std::string`/`std::vector` без затирания и защиты от выгрузки в swap.
