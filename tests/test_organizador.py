"""Pruebas de errores de clasificación, privacidad y persistencia."""
import contextlib
import csv
import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

import jessa_organizador as j


class Clasificacion(unittest.TestCase):
    def test_autor_de_dependencia_no_se_convierte_en_contacto(self):
        unidades = j.analizar_texto('/home/user/.cpan/build/File-Which/LICENSE:15:Copyright Persona <autor@example.org>')
        u = unidades[0]
        self.assertEqual(u['categoria'], 'dependencias')
        self.assertEqual(next(e for e in u['entidades'] if e['tipo'] == 'correo')['contexto'], 'autor_paquete')
        self.assertFalse(u['dinamicas'])

    def test_diccionario_de_codigo_no_es_error_ejecutado(self):
        u = j.analizar_texto('return{name:"PostgreSQL",keywords:"INVALID_PASSWORD CONNECTION_FAILURE HEIGHT"}')[0]
        self.assertEqual(u['categoria'], 'codigo')
        self.assertFalse(u['eventos'])
        self.assertFalse(u['condiciones'])

    def test_pruebas_numericas_no_generan_identificadores(self):
        texto = ', '.join(str(i ** 13) for i in range(20, 60)) + ', ' + '1' * 64
        u = j.analizar_texto(texto)[0]
        self.assertEqual(u['categoria'], 'pruebas_numericas')
        self.assertFalse(u['entidades'])
        u = j.analizar_texto('7' * 60 + ', ' + '8' * 60)[0]
        self.assertEqual(u['categoria'], 'pruebas_numericas')

    def test_funciones_y_paquetes_android_no_son_sitios(self):
        for texto in ('w = csv.writer(f)', 'w.writerow(["nombre", "dominio"])', 'with open("datos.csv") as f:'):
            u = j.analizar_texto(texto)[0]
            self.assertEqual(u['categoria'], 'codigo')
            self.assertFalse(any(e['tipo'] == 'dominio' for e in u['entidades']))
        u = j.analizar_texto('adb shell pm grant com.whatsapp android.permission.READ_EXTERNAL_STORAGE')[0]
        self.assertFalse(any(e['tipo'] == 'dominio' for e in u['entidades']))
        self.assertEqual(len([e for e in u['entidades'] if e['tipo'] == 'identificador']), 2)

    def test_csv_recortado_se_conserva_privado(self):
        u = j.analizar_texto('2026-11-04,12:30:00,Persona,Un mensaje personal')[0]
        self.assertEqual(u['categoria'], 'chat_personal')
        self.assertIn('chat_privado', u['sensibilidad'])

    def test_ocr_no_se_presenta_como_literal_confirmado(self):
        u = j.unidades_de_lineas([{'texto': 'https://example.org', 'caja_ocr': [0, 0, 100, 10], 'confianza_ocr': 70}], 'a.png')[0]
        self.assertEqual(u['entidades'][0]['estado'], 'candidato_ocr_pendiente_de_revision')

    def test_chats_multilinea_privados_y_tipos_linguisticos(self):
        unidades = j.analizar_texto('14/11/2026, 01:20 - Persona: Estoy cansado, ¿puedes ayudarme?\nNo quiero seguir hablando de sexo.\n~ $ echo listo', orden_fecha='dmy')
        self.assertEqual(unidades[0]['categoria'], 'chat_personal')
        self.assertEqual(unidades[0]['condiciones'][0]['base'], 'declaracion_textual')
        self.assertEqual(unidades[1]['categoria'], 'chat_personal')
        self.assertIn('intimo_candidato', unidades[1]['sensibilidad'])
        self.assertEqual(unidades[1]['dinamicas'][0]['tipo'], 'limite_expresado')
        self.assertNotIn('chat_privado', unidades[2]['sensibilidad'])
        self.assertNotIn('sexo', json.dumps(j.vista_publica(unidades[1])))

    def test_continuacion_ocr_grep_de_chat_sigue_privada(self):
        unidades = j.analizar_texto('/home/me/mensajes_semana.csv:213:2026-11-04,12:30:00,Persona,un mensaje\nque continúa en la siguiente línea\n/home/me/.cargo/registry/LICENSE:3:copyright persona')
        self.assertEqual(unidades[1]['categoria'], 'chat_personal')
        self.assertEqual(unidades[2]['categoria'], 'dependencias')
        self.assertEqual(unidades[0]['tiempos'][0]['iso'], '2026-11-04T12:30:00')
        self.assertIsNone(unidades[0]['tiempos'][0]['utc'])

    def test_url_no_prueba_visita_y_no_expone_query(self):
        u = j.analizar_texto('Referencia https://user:pass@EXAMPLE.org/ruta?id=ABC123&token=secreto#fragmento')[0]
        url = next(e for e in u['entidades'] if e['tipo'] == 'url')
        self.assertEqual(url['estado'], 'mencion_documental')
        self.assertEqual(url['host'], 'example.org')
        self.assertEqual(url['publica'], 'https://example.org/ruta')
        publico = json.dumps(j.vista_publica(u))
        self.assertNotIn('secreto', publico)
        self.assertNotIn('user:pass', publico)
        self.assertNotIn('ABC123', publico)

    def test_dominios_no_confunden_archivos_y_simbolos(self):
        u = j.analizar_texto('example.org, files.pythonhosted.org, reporte.json, mapa.py')[0]
        hosts = {e['valor'] for e in u['entidades'] if e['tipo'] == 'dominio'}
        self.assertEqual(hosts, {'example.org', 'files.pythonhosted.org'})
        self.assertFalse(j.analizar_texto('function f(){return process.env.value;}')[0]['entidades'])

    def test_ids_contextuales_y_uuid(self):
        u = j.analizar_texto('id: ABC-123 uuid 12345678-1234-1234-1234-123456789abc')[0]
        valores = {e['valor'] for e in u['entidades'] if e['tipo'] == 'identificador'}
        self.assertIn('ABC-123', valores)
        self.assertIn('12345678-1234-1234-1234-123456789abc', valores)

    def test_resultados_en_sesion_con_objetivo(self):
        texto = ('Starting Nmap 7.95 at 2026-11-14 06:12 UTC\n'
                 'Nmap scan report for 192.168.100.1\n'
                 '80/tcp open http syn-ack nginx\n'
                 'root@localhost:~# echo siguiente\n'
                 '443/tcp open ssl/http syn-ack nginx')
        unidades = j.analizar_texto(texto)
        self.assertEqual(unidades[2]['eventos'][0]['objetivo'], '192.168.100.1')
        self.assertEqual(unidades[2]['eventos'][0]['momento_contextual']['utc'], '2026-11-14T06:12:00+00:00')
        self.assertIsNone(unidades[4]['eventos'][0]['objetivo'])

    def test_interfaz_android_no_fija_hora_del_evento(self):
        u = j.unidades_de_lineas([{'texto': '11:59', 'interfaz_android': True}], 'captura.png')[0]
        self.assertEqual(u['categoria'], 'interfaz_android')
        self.assertEqual(u['tiempos'][0]['rol'], 'hora_interfaz')
        self.assertIsNone(u['tiempos'][0]['utc'])


class Tiempos(unittest.TestCase):
    def test_utc_y_hora_local_sin_zona(self):
        self.assertEqual(j.tiempos('2026-11-14 05:57 UTC')[0]['utc'], '2026-11-14T05:57:00+00:00')
        self.assertIsNone(j.tiempos('2026-11-04T12:30:00')[0]['utc'])
        self.assertEqual(j.tiempos('2026-11-04T12:30:00', zona='America/Mexico_City')[0]['utc'], '2026-11-04T18:30:00+00:00')

    def test_ambiguedad_no_se_resuelve_en_silencio(self):
        self.assertEqual(j.tiempos('04/11/2026, 12:30')[0]['estado'], 'dia_mes_ambiguos')
        self.assertEqual(j.tiempos('04/11/2026, 12:30', orden_fecha='dmy')[0]['iso'], '2026-11-04T12:30:00')
        self.assertEqual(j.tiempos('14/11/26, 12:30')[0]['estado'], 'anio_de_dos_digitos')

    def test_fechas_invalidas_y_cambio_horario(self):
        self.assertEqual(j.tiempos('2026-02-30T10:00:00Z')[0]['estado'], 'no_interpretada')
        self.assertEqual(j.tiempos('2026-11-01T01:30:00', zona='America/New_York')[0]['estado'], 'hora_local_ambigua_por_cambio_de_horario')


class Persistencia(unittest.TestCase):
    def test_importar_exportar_repetir_y_consultar(self):
        with tempfile.TemporaryDirectory() as d:
            base = Path(d); entrada = base / 'entrada'; entrada.mkdir(); salida = base / 'resultado'
            (entrada / 'red.log').write_text('Starting Nmap at 2026-11-14 06:12 UTC\nNmap scan report for 192.168.100.1\n80/tcp open http syn-ack nginx\nReferencia https://example.org/ruta?id=ABC123')
            (entrada / 'chat.txt').write_text('14/11/2026, 01:20 - Persona: Estoy cansado. Hablemos de sexo.\nhttps://privado.example.org/')
            argumentos = ['organizar', str(entrada), '--salida', str(salida), '--orden-fecha', 'dmy']
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(j.main(argumentos), 0)
            db = sqlite3.connect(salida / 'jessa.sqlite3')
            antes = db.execute('SELECT count(*) FROM unidades').fetchone()[0]
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(j.main(argumentos), 0)
            self.assertEqual(json.loads(out.getvalue())['copias_omitidas'], 2)
            self.assertEqual(db.execute('SELECT count(*) FROM unidades').fetchone()[0], antes)
            self.assertEqual(db.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            db.close()
            derivados = ''.join((salida / nombre).read_text() for nombre in ['unidades.jsonl', 'grupos.json', 'contexto_jessa.txt', 'cronologia.json'])
            self.assertNotIn('Hablemos de sexo', derivados)
            self.assertNotIn('privado.example.org', derivados)
            self.assertNotIn('ABC123', (salida / 'grupos.json').read_text())
            self.assertEqual((salida.stat().st_mode & 0o777), 0o700)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(j.main(['consultar', str(salida), '--dominio', 'example.org']), 0)
            self.assertGreater(len(out.getvalue()), 0)
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(j.main(['consultar', str(salida), '--categoria', 'chat_personal', '--privado']), 0)
            self.assertIn('Hablemos de sexo', out.getvalue())

    def test_csv_multilinea_y_json_por_campo(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'export.csv'
            with p.open('w', newline='') as f:
                w = csv.writer(f); w.writerow(['fecha', 'hora', 'autor', 'mensaje'])
                w.writerow(['2026-11-14', '01:20:00', 'Persona', 'Tengo frío\n¿Puedes venir?'])
            filas, _ = j.leer(p, 'eng')
            u = j.unidades_de_lineas(filas, str(p))[0]
            self.assertEqual(u['categoria'], 'chat_personal')
            self.assertEqual(u['tiempos'][0]['iso'], '2026-11-14T01:20:00')
            unidades = j.unidades_de_lineas(list(j.json_lineas({'id': 'ABC123', 'api_key': 'clavedeprueba', 'url': 'https://example.org'})), 'datos.json')
            self.assertEqual(unidades[1]['texto'], '[OCULTO]')
            self.assertEqual(unidades[0]['ubicacion']['puntero_json'], '/id')

    def test_fragmentos_repetidos_no_se_vuelven_independientes(self):
        a = j.analizar_texto('https://example.org', 'a.txt')[0]
        b = j.analizar_texto('https://example.org', 'b.txt')[0]
        grupo = j.agrupar([a, b])['dominios']['example.org']
        self.assertEqual(grupo['menciones'], 2)
        self.assertEqual(grupo['fragmentos_distintos'], 1)


if __name__ == '__main__':
    unittest.main()
