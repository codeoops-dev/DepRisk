package com.example;
import org.yaml.snakeyaml.Yaml;
import org.apache.commons.text.StringSubstitutor;
public class App { public static void main(String[] a) { new Yaml().load("x"); new StringSubstitutor().replace("${a}"); } }
