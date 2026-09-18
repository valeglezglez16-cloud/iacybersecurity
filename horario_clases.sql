-- ================================================================
--  BASE DE DATOS LOCAL: horario_clases
--  Alumno: GONZALEZ GONZALEZ ISRAEL VALERIANO  (Reg. 22300023)
--  CETI Plantel Rio Santiago - Desarrollo de Software - Sem. 8
--  Grupo T-8E1 / Periodo AGO-DIC 2026 / Turno Matutino
--
--  Contiene: Materia, Docente, Ponderacion, Clave, Horario,
--            Rio Virtual y Grupo.
-- ================================================================

DROP DATABASE IF EXISTS horario_clases;
CREATE DATABASE horario_clases
    DEFAULT CHARACTER SET utf8mb4
    DEFAULT COLLATE utf8mb4_unicode_ci;

USE horario_clases;

-- ----------------------------------------------------------------
-- TABLA 1: materias  (una fila por materia)
-- ----------------------------------------------------------------
CREATE TABLE materias (
    clave        VARCHAR(20)  NOT NULL,
    materia      VARCHAR(150) NOT NULL,
    docente      VARCHAR(100) NOT NULL,
    grupo        VARCHAR(10)  NOT NULL,
    `1_parcial`  DECIMAL(5,2) NOT NULL,
    `2_parcial`  DECIMAL(5,2) NOT NULL,
    `3_parcial`  DECIMAL(5,2) NOT NULL,
    rio_virtual  VARCHAR(100) NULL,
    CONSTRAINT pk_materias PRIMARY KEY (clave),
    CONSTRAINT ck_ponderacion CHECK (`1_parcial` + `2_parcial` + `3_parcial` = 100)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ----------------------------------------------------------------
-- TABLA 2: horarios  (una fila por sesion de clase)
-- Relacion 1:N -> una materia tiene varias sesiones a la semana
-- ----------------------------------------------------------------
CREATE TABLE horarios (
    id_horario   INT AUTO_INCREMENT,
    clave        VARCHAR(20) NOT NULL,
    dia          ENUM('Lunes','Martes','Miercoles','Jueves','Viernes','Sabado') NOT NULL,
    hora_inicio  TIME NOT NULL,
    hora_fin     TIME NOT NULL,
    edificio     CHAR(1)     NOT NULL,
    salon        VARCHAR(60) NOT NULL,
    CONSTRAINT pk_horarios PRIMARY KEY (id_horario),
    CONSTRAINT fk_horarios_materias FOREIGN KEY (clave)
        REFERENCES materias (clave)
        ON UPDATE CASCADE
        ON DELETE CASCADE,
    CONSTRAINT uq_sesion UNIQUE (dia, hora_inicio, clave),
    CONSTRAINT ck_horas CHECK (hora_fin > hora_inicio)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- ================================================================
--  DATOS: materias
-- ================================================================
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

-- ================================================================
--  DATOS: horarios (tomados del horario oficial AGO-DIC 2026)
-- ================================================================
INSERT INTO horarios (clave, dia, hora_inicio, hora_fin, edificio, salon) VALUES
-- ---------------------------- LUNES ----------------------------
('18MPEDS0836','Lunes','08:20:00','09:10:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0836','Lunes','09:10:00','10:00:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0832','Lunes','10:50:00','11:40:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0834','Lunes','11:40:00','12:30:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0834','Lunes','12:30:00','13:20:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0837','Lunes','13:20:00','14:10:00','C','C109 - AULA'),
('18MPEDS0835','Lunes','14:10:00','15:00:00','C','C206 - AULA'),

-- ---------------------------- MARTES ---------------------------
('18MDEMCC0833','Martes','07:30:00','08:20:00','C','C109 - AULA'),
('18MDEMCC0833','Martes','08:20:00','09:10:00','C','C109 - AULA'),
('18MDEMCC0833','Martes','09:10:00','10:00:00','C','C109 - AULA'),
('18MPEDS0832','Martes','10:50:00','11:40:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0837','Martes','11:40:00','12:30:00','C','C109 - AULA'),
('18MPEDS0837','Martes','12:30:00','13:20:00','C','C109 - AULA'),
('18MPEDS0833','Martes','13:20:00','14:10:00','A','A106 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0833','Martes','14:10:00','15:00:00','A','A106 - LABORATORIO DE CÓMPUTO'),

-- --------------------------- MIERCOLES -------------------------
('18MDEMCC0833','Miercoles','07:30:00','08:20:00','C','C109 - AULA'),
('18MDEMCC0833','Miercoles','08:20:00','09:10:00','C','C109 - AULA'),
('18MDEMCC0833','Miercoles','09:10:00','10:00:00','C','C109 - AULA'),
('18MPEDS0832','Miercoles','10:50:00','11:40:00','A','A106 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0831','Miercoles','12:30:00','13:20:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0831','Miercoles','13:20:00','14:10:00','A','A206 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0834','Miercoles','14:10:00','15:00:00','C','C209 - LABORATORIO DE CÓMPUTO'),

-- ---------------------------- JUEVES ---------------------------
('18MPEDS0837','Jueves','07:30:00','08:20:00','C','C109 - AULA'),
('18MPEDS0837','Jueves','08:20:00','09:10:00','C','C109 - AULA'),
('18MPEDS0831','Jueves','09:10:00','10:00:00','C','C109 - AULA'),
('18MPEDS0833','Jueves','10:50:00','11:40:00','C','C208 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0832','Jueves','11:40:00','12:30:00','A','A106 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0832','Jueves','12:30:00','13:20:00','A','A106 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0836','Jueves','13:20:00','14:10:00','C','C208 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0836','Jueves','14:10:00','15:00:00','C','C208 - LABORATORIO DE CÓMPUTO'),

-- --------------------------- VIERNES ---------------------------
('18MPEDS0831','Viernes','09:10:00','10:00:00','A','A106 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0831','Viernes','10:00:00','10:50:00','A','A106 - LABORATORIO DE CÓMPUTO'),
('18MPEDS0834','Viernes','11:40:00','12:30:00','A','A205 - LABORATORIO DE CÓMPUTO'),
('TUT201',      'Viernes','12:30:00','13:20:00','C','C109 - AULA'),
('18MPEDS0835','Viernes','13:20:00','14:10:00','C','C206 - AULA'),
('18MPEDS0835','Viernes','14:10:00','15:00:00','C','C206 - AULA');

-- ================================================================
--  VISTA: junta materia + docente + ponderacion + horario
-- ================================================================
CREATE OR REPLACE VIEW v_horario_completo AS
SELECT
    h.dia,
    TIME_FORMAT(h.hora_inicio,'%H:%i') AS hora_inicio,
    TIME_FORMAT(h.hora_fin,   '%H:%i') AS hora_fin,
    m.materia,
    m.docente,
    m.clave,
    m.grupo,
    h.edificio,
    h.salon,
    CONCAT(m.`1_parcial`,'/',m.`2_parcial`,'/',m.`3_parcial`) AS ponderacion,
    m.rio_virtual
FROM horarios h
JOIN materias m ON m.clave = h.clave;

-- ================================================================
--  CONSULTAS DE PRUEBA
-- ================================================================

-- 1) Todas las materias
SELECT * FROM materias;

-- 2) Horario completo de la semana
SELECT * FROM v_horario_completo
ORDER BY FIELD(dia,'Lunes','Martes','Miercoles','Jueves','Viernes','Sabado'), hora_inicio;

-- 3) Horas a la semana por materia
SELECT m.materia,
       COUNT(*) AS sesiones,
       SEC_TO_TIME(SUM(TIME_TO_SEC(TIMEDIFF(h.hora_fin,h.hora_inicio)))) AS horas_semana
FROM materias m
JOIN horarios h ON h.clave = m.clave
GROUP BY m.clave, m.materia
ORDER BY horas_semana DESC;

-- 4) Que me toca el lunes
SELECT hora_inicio, hora_fin, materia, docente, salon
FROM v_horario_completo
WHERE dia = 'Lunes'
ORDER BY hora_inicio;

-- 5) Materias que si tienen Rio Virtual
SELECT materia, clave, rio_virtual
FROM materias
WHERE rio_virtual IS NOT NULL;
