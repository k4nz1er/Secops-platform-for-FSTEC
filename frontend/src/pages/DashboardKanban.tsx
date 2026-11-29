import { useEffect, useMemo, useRef, useState } from "react";
import * as echarts from "echarts";
import {
  Button,
  Card,
  Col,
  Empty,
  Progress,
  Row,
  Segmented,
  Select,
  Space,
  Spin,
  Tag,
  Typography,
  message,
} from "antd";
import {
  CheckCircleOutlined,
  ClockCircleOutlined,
  FileTextOutlined,
  RadarChartOutlined,
  ReloadOutlined,
  SafetyCertificateOutlined,
  StopOutlined,
} from "@ant-design/icons";
import apiClient from "../api/client";

const { Text } = Typography;

interface BduStats {
  total: number;
  closed: number;
  in_progress: number;
  not_relevant: number;
  completion_percentage: number;
}

interface IocStats {
  total: number;
  done: number;
  in_progress: number;
  completion_percentage: number;
}

interface ProgressStats {
  overall_percentage: number;
  done_entities: number;
  total_entities: number;
  letters_total: number;
  letters_in_progress: number;
  letters_completed: number;
  letters_closed: number;
  letters_completion_percentage: number;
}

interface LetterCard {
  source_document: string;
  status: "В работе" | "Выполнено" | "Закрыто";
  categories: string[];
  bdu_total: number;
  bdu_closed: number;
  bdu_not_relevant: number;
  bdu_in_progress: number;
  ioc_total: number;
  ioc_done: number;
  ioc_in_progress: number;
  total_items: number;
  done_items: number;
  progress_percentage: number;
  updated_at: string | null;
}

interface DashboardState {
  bdu_stats: BduStats;
  ioc_stats: IocStats;
  progress: ProgressStats;
  letters: {
    in_progress: LetterCard[];
    completed_or_closed: LetterCard[];
  };
}

interface DonutSlice {
  key: string;
  label: string;
  value: number;
  color: string;
  colorEnd: string;
  percent: number;
}

const LETTER_STATUS_OPTIONS = [
  { value: "В работе", label: "В работе" },
  { value: "Выполнено", label: "Выполнено" },
  { value: "Закрыто", label: "Закрыто" },
];

const MONO_FONT = "var(--ar-font-mono)";

function BduDonutChart({ stats }: { stats: BduStats }) {
  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const chartInstanceRef = useRef<echarts.ECharts | null>(null);
  const [hoveredKey, setHoveredKey] = useState<string | null>(null);

  const slices: DonutSlice[] = useMemo(() => {
    const total = stats.total || 0;
    const pct = (val: number) => (total > 0 ? Math.round((val / total) * 1000) / 10 : 0);
    return [
      {
        key: "closed",
        label: "Закрыты / Выполнены",
        value: stats.closed,
        color: "#10b981",
        colorEnd: "#059669",
        percent: pct(stats.closed),
      },
      {
        key: "in_progress",
        label: "В работе",
        value: stats.in_progress,
        color: "#f42c47",
        colorEnd: "#be123c",
        percent: pct(stats.in_progress),
      },
      {
        key: "not_relevant",
        label: "Не актуальны",
        value: stats.not_relevant,
        color: "#64748b",
        colorEnd: "#475569",
        percent: pct(stats.not_relevant),
      },
    ];
  }, [stats]);

  useEffect(() => {
    const el = chartContainerRef.current;
    if (!el) return;

    const chart = echarts.init(el, undefined, { renderer: "svg" });
    chartInstanceRef.current = chart;

    const resizeObserver = new ResizeObserver(() => {
      chart.resize({ animation: { duration: 220 } });
    });
    resizeObserver.observe(el);

    return () => {
      resizeObserver.disconnect();
      chart.dispose();
      chartInstanceRef.current = null;
    };
  }, []);

  useEffect(() => {
    const chart = chartInstanceRef.current;
    if (!chart) return;

    const nonZeroSlices = slices.filter((s) => s.value > 0);
    const hasData = nonZeroSlices.length > 0;

    const option: echarts.EChartsOption = {
      animation: true,
      animationDuration: 650,
      animationEasing: "cubicOut",
      tooltip: {
        show: hasData,
        trigger: "item",
        confine: true,
        backgroundColor: "rgba(17, 19, 25, 0.96)",
        borderColor: "rgba(255, 255, 255, 0.14)",
        borderWidth: 1,
        padding: [8, 12],
        textStyle: {
          color: "#eceff4",
          fontFamily: "'IBM Plex Sans', sans-serif",
          fontSize: 12.5,
        },
        formatter: "{b}<br/><span style='font-family:JetBrains Mono,monospace;font-weight:600'>{c}</span> ({d}%)",
      },
      series: [
        {
          name: "БДУ",
          type: "pie",
          radius: ["68%", "86%"],
          center: ["50%", "50%"],
          avoidLabelOverlap: false,
          stillShowZeroSum: false,
          label: { show: false },
          labelLine: { show: false },
          itemStyle: {
            borderRadius: 6,
            borderColor: "#111319",
            borderWidth: hasData && nonZeroSlices.length > 1 ? 3 : 0,
          },
          emphasis: {
            scale: true,
            scaleSize: 5,
            itemStyle: {
              shadowBlur: 18,
              shadowColor: "rgba(0, 0, 0, 0.55)",
            },
          },
          data: hasData
            ? nonZeroSlices.map((s) => ({
                name: s.label,
                value: s.value,
                itemStyle: {
                  color: new echarts.graphic.LinearGradient(0, 0, 1, 1, [
                    { offset: 0, color: s.color },
                    { offset: 1, color: s.colorEnd },
                  ]),
                },
              }))
            : [
                {
                  name: "Нет данных",
                  value: 1,
                  itemStyle: { color: "rgba(255, 255, 255, 0.06)" },
                },
              ],
          silent: !hasData,
        },
      ],
    };

    chart.setOption(option, true);

    chart.off("mouseover");
    chart.off("mouseout");
    chart.on("mouseover", (params) => {
      const matched = slices.find((s) => s.label === params.name);
      if (matched) setHoveredKey(matched.key);
    });
    chart.on("mouseout", () => {
      setHoveredKey(null);
    });
  }, [slices]);

  const handleLegendEnter = (slice: DonutSlice) => {
    setHoveredKey(slice.key);
    if (slice.value > 0) {
      chartInstanceRef.current?.dispatchAction({
        type: "highlight",
        seriesIndex: 0,
        name: slice.label,
      });
    }
  };

  const handleLegendLeave = (slice: DonutSlice) => {
    setHoveredKey(null);
    if (slice.value > 0) {
      chartInstanceRef.current?.dispatchAction({
        type: "downplay",
        seriesIndex: 0,
        name: slice.label,
      });
    }
  };

  const activeSlice = slices.find((s) => s.key === hoveredKey) || null;

  return (
    <div
      style={{
        display: "flex",
        alignItems: "center",
        justifyContent: "space-between",
        gap: 28,
        flexWrap: "wrap",
      }}
    >
      <div style={{ position: "relative", width: 204, height: 204, flexShrink: 0 }}>
        <div ref={chartContainerRef} style={{ width: "100%", height: "100%" }} />

        <div
          style={{
            position: "absolute",
            inset: 0,
            display: "flex",
            flexDirection: "column",
            alignItems: "center",
            justifyContent: "center",
            pointerEvents: "none",
            textAlign: "center",
            padding: "0 24px",
          }}
        >
          <span
            style={{
              fontSize: 32,
              fontWeight: 700,
              lineHeight: 1.05,
              fontFamily: MONO_FONT,
              color: activeSlice ? activeSlice.color : "#eceff4",
              transition: "color 0.2s ease",
            }}
          >
            {activeSlice ? activeSlice.value : stats.total}
          </span>
          <Text
            type="secondary"
            style={{
              fontSize: 11.5,
              marginTop: 5,
              letterSpacing: "0.04em",
              textTransform: "uppercase",
            }}
          >
            {activeSlice ? `${activeSlice.percent}%` : "Всего БДУ"}
          </Text>
        </div>
      </div>

      <div style={{ flex: 1, minWidth: 220 }}>
        <Space direction="vertical" size={10} style={{ width: "100%" }}>
          {slices.map((slice) => {
            const isHovered = hoveredKey === slice.key;
            return (
              <div
                key={slice.key}
                onMouseEnter={() => handleLegendEnter(slice)}
                onMouseLeave={() => handleLegendLeave(slice)}
                style={{
                  display: "flex",
                  alignItems: "center",
                  justifyContent: "space-between",
                  padding: "11px 14px",
                  borderRadius: 8,
                  cursor: "pointer",
                  background: isHovered
                    ? "rgba(255, 255, 255, 0.06)"
                    : "rgba(255, 255, 255, 0.025)",
                  border: `1px solid ${
                    isHovered ? "rgba(255, 255, 255, 0.16)" : "rgba(255, 255, 255, 0.06)"
                  }`,
                  transition: "all 0.2s cubic-bezier(0.4, 0, 0.2, 1)",
                }}
              >
                <Space size={10}>
                  <span
                    style={{
                      width: 9,
                      height: 9,
                      borderRadius: "50%",
                      background: slice.color,
                      display: "inline-block",
                      boxShadow: isHovered ? `0 0 10px ${slice.color}` : "none",
                      transition: "box-shadow 0.2s ease",
                    }}
                  />
                  <Text style={{ fontSize: 13.5, color: isHovered ? "#ffffff" : "#d8dee9" }}>
                    {slice.label}
                  </Text>
                </Space>
                <Space size={12}>
                  <Text strong style={{ fontFamily: MONO_FONT, fontSize: 14, color: slice.color }}>
                    {slice.value}
                  </Text>
                  <Text
                    type="secondary"
                    style={{
                      fontFamily: MONO_FONT,
                      fontSize: 12,
                      minWidth: 46,
                      textAlign: "right",
                    }}
                  >
                    {slice.percent}%
                  </Text>
                </Space>
              </div>
            );
          })}
        </Space>
      </div>
    </div>
  );
}

export default function DashboardKanban() {
  const [data, setData] = useState<DashboardState | null>(null);
  const [loading, setLoading] = useState(true);
  const [doneFilter, setDoneFilter] = useState<string>("Все");
  const [updatingDoc, setUpdatingDoc] = useState<string | null>(null);

  const fetchDashboard = async () => {
    setLoading(true);
    try {
      const response = await apiClient.get<DashboardState>("/kanban/dashboard");
      setData(response.data);
    } catch {
      message.error("Не удалось загрузить данные аналитики");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchDashboard();
  }, []);

  const handleLetterStatusChange = async (sourceDocument: string, newStatus: string) => {
    setUpdatingDoc(sourceDocument);
    try {
      await apiClient.patch("/kanban/letters/status", {
        source_document: sourceDocument,
        status: newStatus,
      });
      message.success(`Письмо «${sourceDocument}»: статус → ${newStatus}`);
      await fetchDashboard();
    } catch {
      message.error("Не удалось обновить статус письма");
    } finally {
      setUpdatingDoc(null);
    }
  };

  const filteredCompletedLetters = useMemo(() => {
    const list = data?.letters.completed_or_closed ?? [];
    if (doneFilter === "Выполнено") {
      return list.filter((l) => l.status === "Выполнено");
    }
    if (doneFilter === "Закрыто") {
      return list.filter((l) => l.status === "Закрыто");
    }
    return list;
  }, [data, doneFilter]);

  const renderLetterCard = (letter: LetterCard) => {
    const isWorking = letter.status === "В работе";
    const accentColor = isWorking ? "#e11d38" : "#10b981";
    const statusColor =
      letter.status === "Закрыто"
        ? "success"
        : letter.status === "Выполнено"
          ? "default"
          : "error";

    return (
      <Card
        key={letter.source_document}
        size="small"
        style={{
          marginBottom: 12,
          borderLeft: `3px solid ${accentColor}`,
        }}
        title={
          <Space size={8}>
            <FileTextOutlined style={{ color: accentColor }} />
            <Text
              strong
              style={{
                fontFamily: MONO_FONT,
                fontSize: 13,
                color: "#eceff4",
              }}
            >
              {letter.source_document}
            </Text>
          </Space>
        }
        extra={
          <Select
            size="small"
            value={letter.status}
            options={LETTER_STATUS_OPTIONS}
            loading={updatingDoc === letter.source_document}
            style={{ width: 122 }}
            onChange={(val) => handleLetterStatusChange(letter.source_document, val)}
          />
        }
      >
        <Space direction="vertical" size={10} style={{ width: "100%" }}>
          <Space wrap size={[6, 6]}>
            <Tag color={statusColor} style={{ marginRight: 0 }}>
              {letter.status}
            </Tag>
            {letter.bdu_total > 0 && (
              <Tag
                style={{
                  marginRight: 0,
                  fontFamily: MONO_FONT,
                  background: "rgba(255, 255, 255, 0.04)",
                  borderColor: "rgba(255, 255, 255, 0.12)",
                  color: "#d8dee9",
                }}
              >
                БДУ: {letter.bdu_total}
              </Tag>
            )}
            {letter.ioc_total > 0 && (
              <Tag
                style={{
                  marginRight: 0,
                  fontFamily: MONO_FONT,
                  background: "rgba(225, 29, 56, 0.12)",
                  borderColor: "rgba(225, 29, 56, 0.4)",
                  color: "#fb7185",
                }}
              >
                IOC: {letter.ioc_total}
              </Tag>
            )}
            {letter.bdu_not_relevant > 0 && (
              <Tag
                icon={<StopOutlined />}
                style={{
                  marginRight: 0,
                  fontFamily: MONO_FONT,
                  background: "rgba(100, 116, 139, 0.16)",
                  borderColor: "rgba(100, 116, 139, 0.4)",
                  color: "#cbd5e1",
                }}
              >
                Не акт.: {letter.bdu_not_relevant}
              </Tag>
            )}
          </Space>

          <div style={{ display: "flex", alignItems: "center", gap: 12 }}>
            <Progress
              percent={letter.progress_percentage}
              size="small"
              strokeColor={accentColor}
              trailColor="rgba(255, 255, 255, 0.07)"
              style={{ marginBottom: 0, flex: 1 }}
            />
            <Text type="secondary" style={{ fontSize: 12, fontFamily: MONO_FONT }}>
              {letter.done_items}/{letter.total_items}
            </Text>
          </div>

          <div
            style={{
              display: "flex",
              justifyContent: "space-between",
              flexWrap: "wrap",
              gap: 8,
              paddingTop: 8,
              borderTop: "1px solid rgba(255, 255, 255, 0.06)",
              fontSize: 12,
            }}
          >
            <Space size={14} wrap>
              {letter.bdu_total > 0 && (
                <Text type="secondary">
                  БДУ отработано:{" "}
                  <Text style={{ fontFamily: MONO_FONT, color: "#d8dee9" }}>
                    {letter.bdu_closed + letter.bdu_not_relevant}/{letter.bdu_total}
                  </Text>
                </Text>
              )}
              {letter.ioc_total > 0 && (
                <Text type="secondary">
                  IOC выгружено:{" "}
                  <Text style={{ fontFamily: MONO_FONT, color: "#d8dee9" }}>
                    {letter.ioc_done}/{letter.ioc_total}
                  </Text>
                </Text>
              )}
            </Space>
          </div>
        </Space>
      </Card>
    );
  };

  if (loading && !data) {
    return (
      <div style={{ textAlign: "center", padding: "80px 0" }}>
        <Spin size="large" />
      </div>
    );
  }

  const bduStats: BduStats = data?.bdu_stats ?? {
    total: 0,
    closed: 0,
    in_progress: 0,
    not_relevant: 0,
    completion_percentage: 0,
  };
  const iocStats: IocStats = data?.ioc_stats ?? {
    total: 0,
    done: 0,
    in_progress: 0,
    completion_percentage: 0,
  };
  const progress: ProgressStats = data?.progress ?? {
    overall_percentage: 0,
    done_entities: 0,
    total_entities: 0,
    letters_total: 0,
    letters_in_progress: 0,
    letters_completed: 0,
    letters_closed: 0,
    letters_completion_percentage: 0,
  };
  const inProgressLetters = data?.letters.in_progress ?? [];
  const doneLettersCount = data?.letters.completed_or_closed.length ?? 0;

  return (
    <Space direction="vertical" size={16} style={{ width: "100%" }}>
      <Row gutter={[16, 16]} align="stretch">
        <Col xs={24} xl={14}>
          <Card
            style={{ height: "100%" }}
            title={
              <Space size={8}>
                <SafetyCertificateOutlined style={{ color: "#e11d38" }} />
                <span>Статистика по БДУ в реестре</span>
              </Space>
            }
            extra={
              <div className="ar-status-pill">
                <span
                  style={{
                    width: 7,
                    height: 7,
                    borderRadius: "50%",
                    background: bduStats.completion_percentage >= 100 ? "#10b981" : "#e11d38",
                  }}
                />
                <span>Отработано</span>
                <strong>{Math.round(bduStats.completion_percentage)}%</strong>
              </div>
            }
          >
            <BduDonutChart stats={bduStats} />
          </Card>
        </Col>

        <Col xs={24} xl={10}>
          <Space direction="vertical" size={16} style={{ width: "100%", height: "100%" }}>
            <Card
              size="small"
              title={
                <Space size={8}>
                  <RadarChartOutlined style={{ color: "#e11d38" }} />
                  <span>Индикаторы компрометации (IOC)</span>
                </Space>
              }
              extra={
                <Text strong style={{ fontSize: 22, fontFamily: MONO_FONT, color: "#eceff4" }}>
                  {iocStats.total}
                </Text>
              }
            >
              <Space direction="vertical" size={10} style={{ width: "100%" }}>
                <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12.5 }}>
                  <Text type="secondary">
                    Отработано:{" "}
                    <Text strong style={{ color: "#10b981", fontFamily: MONO_FONT }}>
                      {iocStats.done}
                    </Text>
                  </Text>
                  <Text type="secondary">
                    В работе:{" "}
                    <Text strong style={{ color: "#f42c47", fontFamily: MONO_FONT }}>
                      {iocStats.in_progress}
                    </Text>
                  </Text>
                </div>
                <Progress
                  percent={Math.round(iocStats.completion_percentage)}
                  strokeColor="#e11d38"
                  trailColor="rgba(255, 255, 255, 0.07)"
                  size="small"
                  style={{ marginBottom: 0 }}
                />
              </Space>
            </Card>

            <Card
              size="small"
              style={{ flex: 1 }}
              title={
                <Space size={8}>
                  <CheckCircleOutlined style={{ color: "#10b981" }} />
                  <span>Общий прогресс отработки</span>
                </Space>
              }
              extra={
                <Text strong style={{ fontSize: 20, fontFamily: MONO_FONT, color: "#10b981" }}>
                  {Math.round(progress.overall_percentage)}%
                </Text>
              }
            >
              <Space direction="vertical" size={12} style={{ width: "100%" }}>
                <Progress
                  percent={Math.round(progress.overall_percentage)}
                  status={progress.overall_percentage < 100 ? "active" : "success"}
                  strokeColor={{ from: "#e11d38", to: "#10b981" }}
                  trailColor="rgba(255, 255, 255, 0.07)"
                  style={{ marginBottom: 0 }}
                />
                <div
                  style={{
                    display: "flex",
                    justifyContent: "space-between",
                    flexWrap: "wrap",
                    gap: 8,
                    fontSize: 12.5,
                  }}
                >
                  <Text type="secondary">
                    Записей (БДУ + IOC):{" "}
                    <Text strong style={{ fontFamily: MONO_FONT, color: "#eceff4" }}>
                      {progress.done_entities}/{progress.total_entities}
                    </Text>
                  </Text>
                  <Text type="secondary">
                    Писем отработано:{" "}
                    <Text strong style={{ fontFamily: MONO_FONT, color: "#10b981" }}>
                      {progress.letters_completed + progress.letters_closed}/{progress.letters_total}
                    </Text>
                  </Text>
                </div>
              </Space>
            </Card>
          </Space>
        </Col>
      </Row>

      <div className="ar-toolbar-strip">
        <div className="ar-metric-group">
          <div className="ar-metric-item">
            <span>Всего писем</span>
            <strong>{progress.letters_total}</strong>
          </div>
          <span className="ar-metric-divider" />
          <div className="ar-metric-item">
            <span
              style={{
                width: 7,
                height: 7,
                borderRadius: "50%",
                background: "#f42c47",
              }}
            />
            <span>В работе</span>
            <strong style={{ color: "#f42c47" }}>{progress.letters_in_progress}</strong>
          </div>
          <span className="ar-metric-divider" />
          <div className="ar-metric-item">
            <span
              style={{
                width: 7,
                height: 7,
                borderRadius: "50%",
                background: "#94a3b8",
              }}
            />
            <span>Выполнено</span>
            <strong>{progress.letters_completed}</strong>
          </div>
          <span className="ar-metric-divider" />
          <div className="ar-metric-item">
            <span
              style={{
                width: 7,
                height: 7,
                borderRadius: "50%",
                background: "#10b981",
              }}
            />
            <span>Закрыто</span>
            <strong style={{ color: "#10b981" }}>{progress.letters_closed}</strong>
          </div>
        </div>

        <Button
          size="small"
          icon={<ReloadOutlined />}
          onClick={fetchDashboard}
          loading={loading}
        >
          Обновить
        </Button>
      </div>

      <Row gutter={[16, 16]} align="top">
        <Col xs={24} lg={12}>
          <Card
            title={
              <Space size={8}>
                <ClockCircleOutlined style={{ color: "#e11d38" }} />
                <span>Письма в работе</span>
                <Tag
                  style={{
                    marginLeft: 2,
                    fontFamily: MONO_FONT,
                    background: "rgba(225, 29, 56, 0.14)",
                    borderColor: "rgba(225, 29, 56, 0.35)",
                    color: "#fb7185",
                  }}
                >
                  {inProgressLetters.length}
                </Tag>
              </Space>
            }
          >
            {inProgressLetters.length > 0 ? (
              inProgressLetters.map(renderLetterCard)
            ) : (
              <Empty description="Писем в работе нет" />
            )}
          </Card>
        </Col>

        <Col xs={24} lg={12}>
          <Card
            title={
              <Space size={8}>
                <CheckCircleOutlined style={{ color: "#10b981" }} />
                <span>Завершённые письма</span>
                <Tag
                  style={{
                    marginLeft: 2,
                    fontFamily: MONO_FONT,
                    background: "rgba(16, 185, 129, 0.14)",
                    borderColor: "rgba(16, 185, 129, 0.35)",
                    color: "#34d399",
                  }}
                >
                  {doneLettersCount}
                </Tag>
              </Space>
            }
            extra={
              <Segmented
                size="small"
                options={["Все", "Выполнено", "Закрыто"]}
                value={doneFilter}
                onChange={(val) => setDoneFilter(String(val))}
              />
            }
          >
            {filteredCompletedLetters.length > 0 ? (
              filteredCompletedLetters.map(renderLetterCard)
            ) : (
              <Empty description="Выполненных или закрытых писем пока нет" />
            )}
          </Card>
        </Col>
      </Row>
    </Space>
  );
}
