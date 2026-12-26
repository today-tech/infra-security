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

package infra.security.saml2.jackson;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import com.fasterxml.jackson.annotation.JsonTypeInfo;

import org.jspecify.annotations.NullUnmarked;

import java.util.List;
import java.util.Map;

import infra.security.jackson.SecurityJacksonModules;
import infra.security.saml2.provider.service.authentication.Saml2ResponseAssertion;

/**
 * Jackson Mixin class helps in serialize/deserialize {@link Saml2ResponseAssertion}.
 *
 * @author Sebastien Deleuze
 * @author Josh Cummings
 * @see Saml2JacksonModule
 * @see SecurityJacksonModules
 */
@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
@JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
        isGetterVisibility = JsonAutoDetect.Visibility.NONE)
@JsonIgnoreProperties({ "authenticated" })
@NullUnmarked
class SimpleSaml2ResponseAssertionAccessorMixin {

  @JsonCreator
  SimpleSaml2ResponseAssertionAccessorMixin(@JsonProperty("responseValue") String responseValue,
          @JsonProperty("nameId") String nameId, @JsonProperty("sessionIndexes") List<String> sessionIndexes,
          @JsonProperty("attributes") Map<String, List<Object>> attributes) {
  }

}
