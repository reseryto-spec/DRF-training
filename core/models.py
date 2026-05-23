import bcrypt
from django.db import models

class Role(models.Model):
    '''
    Таблица с ролями
    '''
    name = models.CharField(max_length=50, unique=True)
    description = models.TextField(blank=True, null=True)

    class Meta:
        db_table = "roles"
        verbose_name = "Роль"
        verbose_name_plural = "Роли"

    def __str__(self):
        return self.name

class BusinessElement(models.Model):
    '''
    Тбалица с ресурсами (элементами) приложения
    '''
    code = models.CharField(max_length=50, unique=True)
    description = models.TextField(blank=True, null=True)

    class Meta:
        db_table = "business_elements"
        # ... verbose names ...

    def __str__(self):
        return f"{self.code} ({self.description})"


class AccessRoleRule(models.Model):
    '''
    Таблица доступа [{роль: элемент}: права]
    '''

    role = models.ForeignKey(Role, on_delete=models.CASCADE)
    element = models.ForeignKey(BusinessElement, on_delete=models.CASCADE)

    # Флаги прав
    read = models.BooleanField(default=False)
    read_all = models.BooleanField(default=False)
    create = models.BooleanField(default=False)
    update = models.BooleanField(default=False)
    update_all = models.BooleanField(default=False)
    delete = models.BooleanField(default=False)
    delete_all = models.BooleanField(default=False)

    class Meta:
        db_table = "access_roles_rules"
        constraints = [
            models.UniqueConstraint(fields=['role', 'element'], name='unique_role_element_rule')
        ]

    def __str__(self):
        return f"{self.role.name} -> {self.element.code}"


class User(models.Model):
    '''
    Кастомная модель пользователя
    '''
    first_name = models.CharField(max_length=100)
    last_name = models.CharField(max_length=100)
    patronymic = models.CharField(max_length=100, blank=True, null=True)
    email = models.EmailField(unique=True)

    password_hash = models.CharField(max_length=255)

    role = models.ForeignKey(Role, on_delete=models.PROTECT)
    is_active = models.BooleanField(default=True)

    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    USERNAME_FIELD = 'email'
    REQUIRED_FIELDS = ['first_name', 'last_name', 'role_id']

    class Meta:
        db_table = "users"
        # ...

    def set_password(self, raw_password: str):
        salt = bcrypt.gensalt()
        self.password_hash = bcrypt.hashpw(raw_password.encode('utf-8'), salt).decode('utf-8')

    def check_password(self, raw_password: str) -> bool:
        if not self.password_hash:
            return False
        return bcrypt.checkpw(raw_password.encode('utf-8'), self.password_hash.encode('utf-8'))