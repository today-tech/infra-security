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

package infra.gradle.convention;

import infra.gradle.TestKit;
import org.gradle.testkit.runner.BuildResult;
import org.gradle.testkit.runner.TaskOutcome;
import org.junit.Test;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.io.TempDir;

import java.io.File;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

public class IntegrationTestPluginITest {
	private TestKit testKit;

	@BeforeEach
	void setup(@TempDir Path tempDir) {
		this.testKit = new TestKit(tempDir.toFile());
	}

    @Test
	public void checkWithJavaPlugin() throws Exception {
        BuildResult result = this.testKit.withProjectResource("samples/integrationtest/withjava/")
				.withArguments("check")
				.build();
		assertThat(result.task(":check").getOutcome()).isEqualTo(TaskOutcome.SUCCESS);
		assertThat(new File(testKit.getRootDir(), "build/test-results/integrationTest/")).exists();
		assertThat(new File(testKit.getRootDir(), "build/reports/tests/integrationTest/")).exists();
	}

	@Test
    public void checkWithPropdeps() throws Exception {
        BuildResult result = this.testKit.withProjectResource("samples/integrationtest/withpropdeps/")
				.withArguments("check")
				.build();
		assertThat(result.task(":check").getOutcome()).isEqualTo(TaskOutcome.SUCCESS);
		assertThat(new File(testKit.getRootDir(), "build/test-results/integrationTest/")).exists();
		assertThat(new File(testKit.getRootDir(), "build/reports/tests/integrationTest/")).exists();
	}

	@Test
    public void checkWithGroovy() throws Exception {
		BuildResult result = this.testKit.withProjectResource("samples/integrationtest/withgroovy/")
				.withArguments("check")
				.build();
		assertThat(result.task(":check").getOutcome()).isEqualTo(TaskOutcome.SUCCESS);
		assertThat(new File(testKit.getRootDir(), "build/test-results/integrationTest/")).exists();
		assertThat(new File(testKit.getRootDir(), "build/reports/tests/integrationTest/")).exists();
	}
}
