/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.itest.web;

import infra.http.HttpMethod;
import infra.web.annotation.RequestMapping;
import infra.web.annotation.ResponseBody;
import infra.web.annotation.RestController;

@RestController
public class TestController {

  @RequestMapping(value = "/secure/file?with?special?chars.htm", method = HttpMethod.GET)
  public String sec1255TestUrl() {
    return "I'm file?with?special?chars.htm";
  }

  @RequestMapping("/")
  public String home() {
    return "home";
  }

  @RequestMapping("/secure/index")
  @ResponseBody
  public String secure() {
    return "A Secure Page";
  }

}
