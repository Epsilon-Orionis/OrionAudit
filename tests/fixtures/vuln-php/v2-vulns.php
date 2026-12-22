<?php
$tpl = $twig->createTemplate($_POST["tpl"]);
$xml = simplexml_load_string($rawXml, "SimpleXMLElement", LIBXML_NOENT);
