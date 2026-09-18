import sqlite3
import pandas as pd

def run_script():
    # Connect to in-memory database
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()

    # Create tables in SQLite dialect
    cursor.executescript("""
    CREATE TABLE materias (
        clave        VARCHAR(20)  NOT NULL PRIMARY KEY,
        materia      VARCHAR(150) NOT NULL,
        docente      VARCHAR(100) NOT NULL,
        grupo        VARCHAR(10)  NOT NULL,
        `1_parcial`  DECIMAL(5,2) NOT NULL,
        `2_parcial`  DECIMAL(5,2) NOT NULL,
        `3_parcial`  DECIMAL(5,2) NOT NULL,
        rio_virtual  VARCHAR(100) NULL,
        CHECK (`1_parcial` + `2_parcial` + `3_parcial` = 100)
    );

    CREATE TABLE horarios (
        id_horario   INTEGER PRIMARY KEY AUTOINCREMENT,
        clave        VARCHAR(20) NOT NULL,
        dia          TEXT NOT NULL CHECK(dia IN ('Lunes','Martes','Miercoles','Jueves','Viernes','Sabado')),
        hora_inicio  TIME NOT NULL,
        hora_fin     TIME NOT NULL,
        edificio     CHAR(1)     NOT NULL,
        salon        VARCHAR(60) NOT NULL,
        FOREIGN KEY (clave) REFERENCES materias (clave) ON UPDATE CASCADE ON DELETE CASCADE,
        UNIQUE (dia, hora_inicio, clave),
        CHECK (hora_fin > hora_inicio)
    );

    INSERT INTO materias
        (clave, materia, docente, grupo, `1_parcial`, `2_parcial`, `3_parcial`, rio_virtual)
    VALUES
    ('18MPEDS0831', 'PROGRAMACIÓN AVANZADA II',
     'MARTINEZ RANGEL PEDRO ULISES',      'T-8E1', 20.00, 35.00, 45.00, '233bMCLDS0802_B26'),

    ('18MPEDS0832', 'PROGRAMACIÓN WEB II',
     'PINTO GARCIA MONSERRAT',            'T-8E1', 20.00, 35.00, 45.00, '18MPEDS0832_26B'),

    ('18MPEDS0833', 'SEGURIDAD EN SOFTWARE',
     'DIAZ RODRIGUEZ MARIA LUISA',        'T-8E1', 20.00, 35.00, 45.00, '18MPEDS0833_26B'),

    ('18MPEDS0834', 'SISTEMAS MULTIMEDIA',
     'DIAZ MORENO ERIKA',                 'T-8E1', 20.00, 35.00, 45.00, '18MPEDS0834_26B'),

    ('18MPEDS0835', 'SEGURIDAD EN INFRAESTRUCTURA DE TECNOLOGÍAS DE INFORMACIÓN',
     'HERNANDEZ VELAZQUEZ JUAN CARLOS',   'T-8E1', 20.00, 35.00, 45.00, NULL),

    ('18MPEDS0836', 'SISTEMAS INTELIGENTES',
     'BRAVO LOPEZ RAMON',                 'T-8E1', 20.00, 35.00, 45.00, 'SI_2018_26B'),

    ('18MPEDS0837', 'PROYECTO INTEGRADOR DE DESARROLLO DE SOFTWARE II',
     'RODRIGUEZ ALVAREZ PEDRO',           'T-8E1', 20.00, 35.00, 45.00, 'Proyecto 2_26B'),

    ('18MDEMCC0833','EMPRENDIMIENTO II',
     'RIVAS ALFARO MARIA GABRIELA',       'T-8E',  20.00, 35.00, 45.00, NULL),

    ('TUT201',      'ORIENTACION Y TUTORIA',
     'MARTINEZ RANGEL PEDRO ULISES',      'T-8E1', 20.00, 35.00, 45.00, NULL);

    INSERT INTO horarios (clave, dia, hora_inicio, hora_fin, edificio, salon) VALUES
    ('18MPEDS0836','Lunes','08:20:00','09:10:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0836','Lunes','09:10:00','10:00:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0832','Lunes','10:50:00','11:40:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0834','Lunes','11:40:00','12:30:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0834','Lunes','12:30:00','13:20:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0837','Lunes','13:20:00','14:10:00','C','C109 - AULA'),
    ('18MPEDS0835','Lunes','14:10:00','15:00:00','C','C206 - AULA'),

    ('18MDEMCC0833','Martes','07:30:00','08:20:00','C','C109 - AULA'),
    ('18MDEMCC0833','Martes','08:20:00','09:10:00','C','C109 - AULA'),
    ('18MDEMCC0833','Martes','09:10:00','10:00:00','C','C109 - AULA'),
    ('18MPEDS0832','Martes','10:50:00','11:40:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0837','Martes','11:40:00','12:30:00','C','C109 - AULA'),
    ('18MPEDS0837','Martes','12:30:00','13:20:00','C','C109 - AULA'),
    ('18MPEDS0833','Martes','13:20:00','14:10:00','A','A106 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0833','Martes','14:10:00','15:00:00','A','A106 - LABORATORIO DE CÓMPUTO'),

    ('18MDEMCC0833','Miercoles','07:30:00','08:20:00','C','C109 - AULA'),
    ('18MDEMCC0833','Miercoles','08:20:00','09:10:00','C','C109 - AULA'),
    ('18MDEMCC0833','Miercoles','09:10:00','10:00:00','C','C109 - AULA'),
    ('18MPEDS0832','Miercoles','10:50:00','11:40:00','A','A106 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0831','Miercoles','12:30:00','13:20:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0831','Miercoles','13:20:00','14:10:00','A','A206 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0834','Miercoles','14:10:00','15:00:00','C','C209 - LABORATORIO DE CÓMPUTO'),

    ('18MPEDS0837','Jueves','07:30:00','08:20:00','C','C109 - AULA'),
    ('18MPEDS0837','Jueves','08:20:00','09:10:00','C','C109 - AULA'),
    ('18MPEDS0831','Jueves','09:10:00','10:00:00','C','C109 - AULA'),
    ('18MPEDS0833','Jueves','10:50:00','11:40:00','C','C208 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0832','Jueves','11:40:00','12:30:00','A','A106 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0832','Jueves','12:30:00','13:20:00','A','A106 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0836','Jueves','13:20:00','14:10:00','C','C208 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0836','Jueves','14:10:00','15:00:00','C','C208 - LABORATORIO DE CÓMPUTO'),

    ('18MPEDS0831','Viernes','09:10:00','10:00:00','A','A106 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0831','Viernes','10:00:00','10:50:00','A','A106 - LABORATORIO DE CÓMPUTO'),
    ('18MPEDS0834','Viernes','11:40:00','12:30:00','A','A205 - LABORATORIO DE CÓMPUTO'),
    ('TUT201',      'Viernes','12:30:00','13:20:00','C','C109 - AULA'),
    ('18MPEDS0835','Viernes','13:20:00','14:10:00','C','C206 - AULA'),
    ('18MPEDS0835','Viernes','14:10:00','15:00:00','C','C206 - AULA');

    CREATE VIEW v_horario_completo AS
    SELECT
        h.dia,
        strftime('%H:%M', h.hora_inicio) AS hora_inicio,
        strftime('%H:%M', h.hora_fin) AS hora_fin,
        m.materia,
        m.docente,
        m.clave,
        m.grupo,
        h.edificio,
        h.salon,
        m.`1_parcial` || '/' || m.`2_parcial` || '/' || m.`3_parcial` AS ponderacion,
        m.rio_virtual
    FROM horarios h
    JOIN materias m ON m.clave = h.clave;
    """)

    queries = [
        ("1) TODAS LAS MATERIAS", "SELECT * FROM materias;"),
        ("2) HORARIO COMPLETO DE LA SEMANA", """
            SELECT * FROM v_horario_completo
            ORDER BY CASE dia 
                WHEN 'Lunes' THEN 1 
                WHEN 'Martes' THEN 2 
                WHEN 'Miercoles' THEN 3 
                WHEN 'Jueves' THEN 4 
                WHEN 'Viernes' THEN 5 
                WHEN 'Sabado' THEN 6 
            END, hora_inicio;
        """),
        ("3) HORAS A LA SEMANA POR MATERIA", """
            SELECT m.materia,
                   COUNT(*) AS sesiones,
                   printf('%02d:%02d:00',
                          SUM((strftime('%s', h.hora_fin) - strftime('%s', h.hora_inicio))) / 3600,
                          (SUM((strftime('%s', h.hora_fin) - strftime('%s', h.hora_inicio))) % 3600) / 60
                   ) AS horas_semana
            FROM materias m
            JOIN horarios h ON h.clave = m.clave
            GROUP BY m.clave, m.materia
            ORDER BY (SUM((strftime('%s', h.hora_fin) - strftime('%s', h.hora_inicio)))) DESC;
        """),
        ("4) ¿QUÉ ME TOCA EL LUNES?", """
            SELECT hora_inicio, hora_fin, materia, docente, salon
            FROM v_horario_completo
            WHERE dia = 'Lunes'
            ORDER BY hora_inicio;
        """),
        ("5) MATERIAS QUE SÍ TIENEN RÍO VIRTUAL", """
            SELECT materia, clave, rio_virtual
            FROM materias
            WHERE rio_virtual IS NOT NULL;
        """)
    ]

    pd.set_option('display.max_columns', None)
    pd.set_option('display.width', 1000)

    for title, q in queries:
        print(f"\n=======================================================")
        print(f"  {title}")
        print(f"=======================================================")
        df = pd.read_sql_query(q, conn)
        print(df.to_string(index=False))

if __name__ == "__main__":
    run_script()

