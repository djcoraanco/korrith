Korrith PHP skeleton

Esta carpeta contiene un esqueleto inicial para reimplantar Korrith en PHP (Laravel).

Estructura incluida:
- `app/` — skeleton para Commands, Jobs, Services, Models
- `routes/` — `api.php`, `web.php` placeholders
- `database/migrations/` — placeholders para migraciones
- `wp-plugin/` — esqueleto de plugin WordPress

Siguientes pasos recomendados:
1. Revisar `php/PLAN.md` (en la raíz del repo) para el plan completo.
2. Si estás de acuerdo: ejecutar el scaffolding completo con Composer para crear un proyecto Laravel funcional:

```bash
# desde la raíz del repo
cd php
composer create-project --prefer-dist laravel/laravel .
php artisan key:generate
```

3. Después, copiar las plantillas en `app/`, ejecutar migraciones y configurar `.env`.

Si quieres que ejecute el scaffolding ahora, dímelo y lo ejecuto (requiere Composer instalado).