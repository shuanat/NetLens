using System.Net;

namespace NetLens.Core.Models;

/// <summary>Результат запроса «куда пойдёт пакет на адрес X».</summary>
/// <param name="Destination">Запрошенный адрес.</param>
/// <param name="Found">Нашла ли ОС маршрут (иначе сеть/хост недостижимы).</param>
/// <param name="Selected">Маршрут, выбранный ОС (источник истины, R-02); в таблице не найден — null.</param>
/// <param name="SourceAddress">Адрес источника, который выберет ОС.</param>
/// <param name="InterfaceIndex">Интерфейс выбранного маршрута.</param>
/// <param name="Candidates">Маршруты, покрывающие адрес, в порядке собственной оценки (длина префикса, затем итоговая метрика).</param>
/// <param name="Reason">Explanation of the choice. The UI translates it.</param>
/// <param name="MatchesOsDecision">Совпал ли первый кандидат собственной оценки с выбором ОС.</param>
public sealed record RouteDecision(
    IPAddress Destination,
    bool Found,
    RouteEntry? Selected,
    IPAddress? SourceAddress,
    uint? InterfaceIndex,
    IReadOnlyList<RouteEntry> Candidates,
    Msg Reason,
    bool MatchesOsDecision);
