# inspector.py
import hashlib
import requests
import sys
import re
from colorama import init, Fore, Style

# Инициализация colorama
init(autoreset=True)

# Распространённые слабые пароли (топ-20 для примера, в реальности можно расширить)
COMMON_PASSWORDS = {
    "123456", "123456789", "qwerty", "password", "1234567", "12345678", "12345", 
    "111111", "1234567890", "123123", "abc123", "1234", "password1", "iloveyou", 
    "admin", "welcome", "monkey", "login", "starwars", "letmein"
}

def check_length(password: str) -> bool:
    return len(password) >= 8

def check_uppercase(password: str) -> bool:
    return bool(re.search(r"[A-Z]", password))

def check_lowercase(password: str) -> bool:
    return bool(re.search(r"[a-z]", password))

def check_digit(password: str) -> bool:
    return bool(re.search(r"[0-9]", password))

def check_special(password: str) -> bool:
    return bool(re.search(r"[!@#$%^&*(),.?\":{}|<>]", password))

def check_common(password: str) -> bool:
    return password.lower() in COMMON_PASSWORDS

def check_pwned(password: str) -> int:
    """
    Проверяет, участвовал ли пароль в утечках, через API Have I Been Pwned.
    Использует k-anonymity: отправляет только первые 5 символов хеша.
    """
    sha1_password = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
    prefix = sha1_password[:5]
    suffix = sha1_password[5:]

    try:
        response = requests.get(f"https://api.pwnedpasswords.com/range/{prefix}", timeout=10)
        if response.status_code != 200:
            print(f"{Fore.YELLOW}⚠️  Не удалось проверить утечки (API недоступно){Style.RESET_ALL}")
            return -1

        hashes = (line.split(':') for line in response.text.splitlines())
        for h, count in hashes:
            if h == suffix:
                return int(count)
        return 0
    except requests.RequestException:
        print(f"{Fore.YELLOW}⚠️  Ошибка сети при проверке утечек{Style.RESET_ALL}")
        return -1

def main():
    if len(sys.argv) != 2:
        print(f"{Fore.CYAN}Usage: python inspector.py <password>{Style.RESET_ALL}")
        print(f"Пример: python inspector.py MyS3cureP@ss2025")
        return

    password = sys.argv[1]

    print(f"\n🔐 Анализ пароля: {Fore.YELLOW}{password}{Style.RESET_ALL}")
    print(f"{'-' * 50}")

    # 1. Проверка длины
    length_ok = check_length(password)
    print(f"{'✅' if length_ok else '❌'} Длина ≥ 8 символов")

    # 2. Заглавные
    upper_ok = check_uppercase(password)
    print(f"{'✅' if upper_ok else '❌'} Есть заглавные буквы (A-Z)")

    # 3. Строчные
    lower_ok = check_lowercase(password)
    print(f"{'✅' if lower_ok else '❌'} Есть строчные буквы (a-z)")

    # 4. Цифры
    digit_ok = check_digit(password)
    print(f"{'✅' if digit_ok else '❌'} Есть цифры (0-9)")

    # 5. Спецсимволы
    special_ok = check_special(password)
    print(f"{'✅' if special_ok else '❌'} Есть спецсимволы (!@#$% и др.)")

    # 6. Распространённый?
    common = check_common(password)
    print(f"{'❌' if common else '✅'} Не входит в список распространённых паролей")

    # 7. Утечки
    print(f"🔍 Проверка на участие в утечках (Have I Been Pwned)...")
    pwned_count = check_pwned(password)
    if pwned_count > 0:
        print(f"❌ Участвовал в утечках: {Fore.RED}{pwned_count} раз{Style.RESET_ALL}")
    elif pwned_count == 0:
        print(f"✅ Не найден в утечках")
    # Если -1 — уже вывели предупреждение

    print(f"\n{'=' * 50}")
    # Итоговая оценка
    checks = [length_ok, upper_ok, lower_ok, digit_ok, special_ok, not common]
    passed = sum(checks)
    total = len(checks)

    if pwned_count > 0:
        print(f"{Fore.RED}🔴 Пароль НЕБЕЗОПАСЕН: участвовал в утечках{Style.RESET_ALL}")
    elif passed == total and pwned_count == 0:
        print(f"{Fore.GREEN}✅ Пароль СИЛЬНЫЙ и безопасен{Style.RESET_ALL}")
    elif passed >= 4:
        print(f"{Fore.YELLOW}🟡 Пароль УДОВЛЕТВОРИТЕЛЬНЫЙ, но можно улучшить{Style.RESET_ALL}")
    else:
        print(f"{Fore.RED}🔴 Пароль СЛАБЫЙ и небезопасен{Style.RESET_ALL}")

if __name__ == "__main__":
    main()
