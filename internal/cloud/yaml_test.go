package cloud

import "gopkg.in/yaml.v3"

func yamlUnmarshal(src string, into any) error { return yaml.Unmarshal([]byte(src), into) }
