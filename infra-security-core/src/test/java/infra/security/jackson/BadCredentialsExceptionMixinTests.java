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

package infra.security.jackson;

import org.json.JSONException;
import org.junit.jupiter.api.Test;
import org.skyscreamer.jsonassert.JSONAssert;

import java.io.IOException;

import infra.security.authentication.BadCredentialsException;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * @author Yannick Lombardi
 */
public class BadCredentialsExceptionMixinTests extends AbstractMixinTests {

  // @formatter:off
	private static final String EXCEPTION_JSON = "{"
		+ "\"@class\": \"infra.security.authentication.BadCredentialsException\","
		+ "\"localizedMessage\": \"message\", "
		+ "\"message\": \"message\", "
		+ "\"suppressed\": [\"[Ljava.lang.Throwable;\",[]]"
		+ "}";
	// @formatter:on
  @Test
  public void serializeBadCredentialsExceptionMixinTest() throws JSONException {
    BadCredentialsException exception = new BadCredentialsException("message");
    String serializedJson = this.mapper.writeValueAsString(exception);
    JSONAssert.assertEquals(EXCEPTION_JSON, serializedJson, true);
  }

  @Test
  public void deserializeBadCredentialsExceptionMixinTest() throws IOException {
    BadCredentialsException exception = this.mapper.readValue(EXCEPTION_JSON, BadCredentialsException.class);
    assertThat(exception).isNotNull();
    assertThat(exception.getCause()).isNull();
    assertThat(exception.getMessage()).isEqualTo("message");
    assertThat(exception.getLocalizedMessage()).isEqualTo("message");
  }

}
