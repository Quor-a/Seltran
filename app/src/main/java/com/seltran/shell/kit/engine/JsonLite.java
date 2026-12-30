package com.seltran.shell.kit.engine;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 极简 JSON 对象解析器（纯 Java，无第三方依赖）。
 *
 * <p>按 JSON 语法递归下降扫描，字符串与数字区分类型：
 * 字符串值返回 {@link String}，数字值返回 {@link Num}（保留原始文本），
 * 因此 {@code "uid":10506} 不会被当成字符串去误读下一个 {@code "pkg"} 字段。
 */
public final class JsonLite {

    private JsonLite() { }

    /** 数字字面量包装，保留原始文本以供调用方自行转 long/int。 */
    public static final class Num {
        public final String raw;
        public Num(String raw) { this.raw = raw; }
        @Override public String toString() { return raw; }
    }

    /** 解析顶层 JSON 对象；非对象或语法错误返回空 Map。 */
    public static Map<String, Object> parseObject(String s) {
        Map<String, Object> empty = new LinkedHashMap<>();
        if (s == null) return empty;
        Parser p = new Parser(s);
        p.ws();
        Object v = p.value();
        if (v instanceof Map<?, ?>) {
            Map<String, Object> out = new LinkedHashMap<>();
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                out.put(String.valueOf(e.getKey()), e.getValue());
            }
            return out;
        }
        return empty;
    }

    /** 取字符串字段；字段缺失或值非字符串返回 null。 */
    public static String str(Map<String, Object> obj, String key) {
        Object v = obj.get(key);
        return v instanceof String ? (String) v : null;
    }

    /** 取数字字段原始文本；字段缺失或值非数字返回 null。 */
    public static String num(Map<String, Object> obj, String key) {
        Object v = obj.get(key);
        return v instanceof Num ? ((Num) v).raw : null;
    }

    private static final class Parser {
        final String s;
        int p = 0;
        Parser(String s) { this.s = s; }

        void ws() {
            while (p < s.length() && Character.isWhitespace(s.charAt(p))) p++;
        }

        Object value() {
            ws();
            if (p >= s.length()) return null;
            char c = s.charAt(p);
            if (c == '{') return object();
            if (c == '[') return array();
            if (c == '"') return string();
            if (c == 't' && s.startsWith("true", p)) { p += 4; return Boolean.TRUE; }
            if (c == 'f' && s.startsWith("false", p)) { p += 5; return Boolean.FALSE; }
            if (c == 'n' && s.startsWith("null", p)) { p += 4; return null; }
            return number();
        }

        Map<String, Object> object() {
            Map<String, Object> m = new LinkedHashMap<>();
            p++; // '{'
            ws();
            if (p < s.length() && s.charAt(p) == '}') { p++; return m; }
            while (p < s.length()) {
                ws();
                if (p >= s.length() || s.charAt(p) != '"') break;
                String k = string();
                ws();
                if (p >= s.length() || s.charAt(p) != ':') break;
                p++;
                m.put(k, value());
                ws();
                if (p < s.length() && s.charAt(p) == ',') { p++; continue; }
                if (p < s.length() && s.charAt(p) == '}') { p++; break; }
                break;
            }
            return m;
        }

        List<Object> array() {
            List<Object> a = new ArrayList<>();
            p++; // '['
            ws();
            if (p < s.length() && s.charAt(p) == ']') { p++; return a; }
            while (p < s.length()) {
                a.add(value());
                ws();
                if (p < s.length() && s.charAt(p) == ',') { p++; continue; }
                if (p < s.length() && s.charAt(p) == ']') { p++; break; }
                break;
            }
            return a;
        }

        String string() {
            StringBuilder sb = new StringBuilder();
            p++; // '"'
            while (p < s.length()) {
                char c = s.charAt(p++);
                if (c == '"') break;
                if (c == '\\' && p < s.length()) {
                    char nx = s.charAt(p++);
                    switch (nx) {
                        case '"': sb.append('"'); break;
                        case '\\': sb.append('\\'); break;
                        case '/': sb.append('/'); break;
                        case 'n': sb.append('\n'); break;
                        case 'r': sb.append('\r'); break;
                        case 't': sb.append('\t'); break;
                        case 'b': sb.append('\b'); break;
                        case 'f': sb.append('\f'); break;
                        case 'u':
                            if (p + 4 <= s.length()) {
                                try {
                                    sb.append((char) Integer.parseInt(s.substring(p, p + 4), 16));
                                    p += 4;
                                } catch (NumberFormatException e) {
                                    sb.append('u');
                                }
                            } else sb.append('u');
                            break;
                        default: sb.append(nx);
                    }
                } else sb.append(c);
            }
            return sb.toString();
        }

        Num number() {
            int start = p;
            if (p < s.length() && (s.charAt(p) == '-' || s.charAt(p) == '+')) p++;
            while (p < s.length()) {
                char c = s.charAt(p);
                if (Character.isDigit(c) || c == '.' || c == 'e' || c == 'E' || c == '-' || c == '+') p++;
                else break;
            }
            return p > start ? new Num(s.substring(start, p)) : null;
        }
    }
}
