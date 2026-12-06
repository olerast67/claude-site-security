import asyncio
import os

from aiogram import Bot, Dispatcher
from aiogram.types import PreCheckoutQuery

bot = Bot(token=os.environ["BOT_TOKEN"])
dp = Dispatcher()


@dp.pre_checkout_query()
async def pre_checkout(query: PreCheckoutQuery):
    await query.answer(ok=True)


async def main():
    await dp.start_polling(bot)


if __name__ == "__main__":
    asyncio.run(main())
