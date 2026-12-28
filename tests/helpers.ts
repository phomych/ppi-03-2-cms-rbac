import { pool } from '../src/db.ts';

// Сервіс пише в журнал уже після відповіді. Чекаємо, доки всі запити до бази
// завершаться, інакше наступний тест очистить таблиці посеред запису.
export async function databaseIdle(): Promise<void> {
  while (pool.waitingCount > 0 || pool.idleCount < pool.totalCount) {
    await new Promise((resolve) => setTimeout(resolve, 5));
  }
}
