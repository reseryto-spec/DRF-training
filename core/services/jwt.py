import jwt
from datetime import datetime, timedelta, timezone
from django.conf import settings

# Настройки токена (можно вынести в .env, но для тестового задания возьмём из settings)
JWT_SECRET = getattr(settings, 'JWT_SECRET_KEY', settings.SECRET_KEY)
JWT_ALGORITHM = 'HS256'
ACCESS_TOKEN_EXPIRE_HOURS = 24  # Срок жизни access-токена

def generate_jwt_token(user):
    """Создаёт JWT-токен с payload, содержащим id и роль пользователя."""
    payload = {
        'user_id': user.id,
        'role_id': user.role_id,
        'iat': datetime.now(timezone.utc),           # Время выпуска
        'exp': datetime.now(timezone.utc) + timedelta(hours=ACCESS_TOKEN_EXPIRE_HOURS)  # Время истечения
    }
    # jwt.encode возвращает строку в PyJWT >= 2.0
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

def decode_jwt_token(token: str):
    """Валидирует и расшифровывает токен. Возвращает payload или None при ошибке."""
    try:
        # jwt автоматически проверяет подпись и срок действия (exp)
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return payload
    except jwt.ExpiredSignatureError:
        return None  # Токен просрочен
    except jwt.InvalidTokenError:
        return None  # Токен изменён, битая сигнатура или неверный алгоритм