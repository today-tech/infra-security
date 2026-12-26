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

package infra.security.aot.hint;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.stream.Stream;

import infra.aot.hint.RuntimeHints;
import infra.aot.hint.RuntimeHintsRegistrar;
import infra.aot.hint.predicate.RuntimeHintsPredicates;
import infra.util.ClassUtils;
import infra.util.InfraStrategies;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Tests for {@link OneTimeTokenRuntimeHints}
 *
 * @author Max Batischev
 */
class OneTimeTokenRuntimeHintsTests {

  private final RuntimeHints hints = new RuntimeHints();

  @BeforeEach
  void setup() {
    InfraStrategies.forResourceLocation("META-INF/config/aot.factories")
            .load(RuntimeHintsRegistrar.class)
            .forEach((registrar) -> registrar.registerHints(this.hints, ClassUtils.getDefaultClassLoader()));
  }

  @ParameterizedTest
  @MethodSource("getOneTimeTokensSqlFiles")
  void oneTimeTokensSqlFilesHasHints(String schemaFile) {
    assertThat(RuntimeHintsPredicates.resource().forResource(schemaFile)).accepts(this.hints);
  }

  private static Stream<String> getOneTimeTokensSqlFiles() {
    return Stream.of("infra/security/core/ott/jdbc/one-time-tokens-schema.sql");
  }

}
