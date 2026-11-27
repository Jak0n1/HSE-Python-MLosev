from pathlib import Path
from textwrap import fill

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

EVENTS_FILE = 'events.json'
CHART_FILE = 'signature_distribution.png'


class EventLog:
    def __init__(self, file_path):
        data = pd.read_json(file_path)
        if 'events' not in data:
            raise ValueError('В файле отсутствует список событий events.')

        self.events = pd.json_normalize(data['events'])
        if self.events.index.empty:
            raise ValueError('Список событий пуст.')
        if 'signature' not in self.events or self.events['signature'].isna().any():
            raise ValueError('У каждого события должна быть сигнатура.')

    def get_statistics(self):
        counts = self.events['signature'].value_counts()
        statistics = counts.rename('Количество').to_frame()
        statistics['Доля, %'] = (counts / len(self.events) * 100).round(1)
        return statistics

    def print_statistics(self): # Выводим статистику
        statistics = self.get_statistics()
        print(f'Всего событий: {len(self.events)}')
        print(f'Уникальных сигнатур: {len(statistics)}')
        print(statistics.to_string())

    def plot_distribution(self, file_path):
        counts = self.get_statistics()['Количество']
        labels = [fill(signature, 45) for signature in counts.index]

        # Готовим рисунок и область, в которой появятся столбики
        sns.set_theme(style='whitegrid')
        figure, chart = plt.subplots(
            figsize=(11, 6.5),
            layout='constrained',
        )

        bars = chart.barh(y=labels, width=counts.values, color='#347594')
        chart.invert_yaxis()  # Самая частая сигнатура будет сверху, как и должно быть
        chart.bar_label(bars, padding=5)

        # Подписываем ось и сохраняем готовый рисунок (может для презентации пригодится, мало ли)
        chart.set_xlabel('Кол-во событий')
        chart.set_title('Распределение событий по сигнатурам')
        chart.grid(axis='y', visible=False)
        figure.savefig(file_path, dpi=160)
        print(f'График сохранён тут: {file_path}')
        plt.show()


if __name__ == '__main__':
    folder = Path(__file__).resolve().parent
    log = EventLog(folder / EVENTS_FILE)
    log.print_statistics()
    log.plot_distribution(folder / CHART_FILE)
