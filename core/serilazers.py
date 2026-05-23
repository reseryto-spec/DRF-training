from rest_framework import serializers
from core.models import User, Role


class RegisterSerializer(serializers.Serializer):
    first_name = serializers.CharField(max_length=100)
    last_name = serializers.CharField(max_length=100)
    patronymic = serializers.CharField(max_length=100, required=False, allow_null=True)
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)
    password_confirm = serializers.CharField(write_only=True)

    def validate_email(self, value):
        if User.objects.filter(email=value).exists():
            raise serializers.ValidationError("Пользователь с таким email уже зарегистрирован.")
        return value

    def validate(self, data):
        if data['password'] != data['password_confirm']:
            raise serializers.ValidationError("Пароли не совпадают.")
        if len(data['password']) < 6:
            raise serializers.ValidationError("Пароль должен содержать минимум 6 символов.")
        return data

    def create(self, validated_data):
        validated_data.pop('password_confirm')
        # Берём роль 'user' по умолчанию. Если её нет в БД, создаём.
        default_role, _ = Role.objects.get_or_create(
            name='user',
            defaults={'description': 'Базовый пользователь'}
        )

        user = User(
            first_name=validated_data['first_name'],
            last_name=validated_data['last_name'],
            patronymic=validated_data.get('patronymic'),
            email=validated_data['email'],
            role=default_role
        )
        user.set_password(validated_data['password'])  # Вызывает наш bcrypt-хешер
        user.save()
        return user


class LoginSerializer(serializers.Serializer):
    email = serializers.EmailField()
    password = serializers.CharField(write_only=True)

    def validate(self, data):
        email = data.get('email')
        password = data.get('password')

        try:
            user = User.objects.get(email=email)
        except User.DoesNotExist:
            # Не говорим явно "email не найден", чтобы не помогать перебору аккаунтов
            raise serializers.ValidationError("Неверный email или пароль.")

        if not user.is_active:
            raise serializers.ValidationError("Аккаунт деактивирован.")

        if not user.check_password(password):
            raise serializers.ValidationError("Неверный email или пароль.")

        data['user'] = user
        return data